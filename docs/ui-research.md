# Kage Desktop UI & CLI Contract Research & Gap Audit (vs. Burp Suite Pro & Caido)

> **Phạm vi audit (Re-audit lần 6):** Toàn bộ source code `kage-desktop` (`app/src/`, **68 file committed, 68.265 LOC**; +10 sửa đổi unstaged WIP `+65/-27 LOC` → 68.303 LOC working tree), **`crates/kage-query/`** (**4 file, 1.421 LOC** + `query.pest`, **30 keys**), và toàn bộ **CLI / MCP / Daemon Contract** (`crates/kage/src/`, **18 file, 6.866 LOC**; `crates/kage-daemon/src/cli.rs` & `fns/`, **42 file, 29.079 LOC, 230 RPC / 44 namespaces**), đối chiếu với `crates/kage-proxy/`, `crates/kage-engine/`, `crates/kage-scan/` (**52 active checks / 91 active rules + 19 passive scripts / 111 passive rules**), `docs/decisions.md` (**`DR-1..DR-18`**), `docs/design/`, `skills/kage/SKILL.md`, `README.md`, cùng bộ tính năng thực tế của **Burp Suite Professional (2025–2026)** và **Caido (2025–2026)** trên **`HEAD e2d9036`**.
>
> **Tiến độ qua 6 mốc audit:**
> - **Lần 1 (`cd3b74d`):** 42 file · ~25.174 LOC · 66 / 197 RPC (33,5%) · 13 tab (+`Identity` WIP)
> - **Lần 2 (`e0f228d`, +2 commit):** 57 file · 38.427 LOC · 113 / 197 RPC (57,4%) · 14 tab (11/14 detachable)
> - **Lần 3 (`52010ad`, +14 commit):** 57 file · 42.969 LOC · 115 / 199 RPC (57,8%) · 14 tab (12/14 detachable) · phát hiện 10 cụm bug hồi quy Crash/High/Medium
> - **Lần 4 (`9847bf9`, +2 commit):** 57 file · 43.864 LOC · 115 / 199 RPC (57,8%) · đóng sạch cụm bug P0 lần 3, revamp Startup Wizard, live events `history-rm`/`history-annotate`, mở rộng audit CLI Contract & WS Repeater
> - **Lần 5 (`c60f481`, +7 commit):** 59 file · 47.707 LOC · 127 / 204 RPC (62,3%) · 14 tab (12/14 detachable) · `kage-query` + `All history` + push feed, `Target › Issue definitions`, Persistent WS (`ws.open`) + `ws_intruder`, Inline Diff, Intercept `keep_length`/`reencode`/`icpt.annotate`, vá cụm shadow CLI
> - **Lần 6 (`HEAD e2d9036`, +27 commit `5a1796f..e2d9036`):** **68 file · 68.265 LOC** (+22.124/-1.566 LOC trong `app/src/`; +37.174/-3.555 LOC qua 221 file toàn repo; +10 file unstaged WIP `+65/-27 LOC`) · **196 / 230 RPC (85,2%)** (**29 Full · 10 Partial · 5 Unexposed(0%)**) · **8 / 8 `job.start` kinds (100%)** · **15 tab (13/15 detachable, tùy biến ẩn/đổi thứ tự/pin + 24 custom hotkeys)** · ra mắt **`Scripts` workbench** (Exec REPL, Script Jobs, Snippets, Environments `{{env:}}`, Hosted Files, Hooks), **Active Scan Launcher** + **Issue Triage/New Issue/Report Export (gồm PDF)**, **Global Search (`⌘⇧F`)**, **3-pane Site Map + Scope Check/Audit + Recursive Discover**, **Repeater Tab Groups / Drag-reorder / Send Group (`single_packet`) / Follow Redirects / Named Fingerprints / gRPC & GraphQL Schema Browsers + `graphql.recover`**, **Intruder 9 Generators + Per-Set Processing (`skip:`) + Grep/Extract/Redirects/Retries + 200k Results Workspace**, **Full Utilities overhaul** (Decoder 104 ops/Hex/Unbake/Recipes, Comparer Side-by-Side Sync Scroll, Sequencer Entropy/FIPS Charts + 5 locations + History, Collaborator Payloads/Labels/Export, Logger All-History/Presets/Capture/Audit Log, Organizer Colors/Tags/Rename/Export), **Identity 8 sub-tabs** (+**Passkeys 9/9**, **Captcha 4/4**, **Authz Live `authz_live` & Matrix Diff**, **Secrets Reveal & Vault Seal/Unseal/FUJIN**, **Mail Wait/Unmatched**, **Persona Macros**), **Browser 19/21 RPC** (Cookies/Storage/Console/CDP/Shot/WebAuthn/Engine), **Runtime Listeners (`listen.*` 3/3) + mTLS CRUD + `.kpack` Export/Backup + Burp/mitmproxy Import + Promote Temp Project + Linked Projects**, và đóng toàn bộ 8 lỗi CLI Contract lần 5 (mở rộng MCP `core` lên 18 NS = 105 tools).
>
> **Nguyên tắc:** 100% bám theo code thực tế trên `HEAD e2d9036` (ghi chú rõ điểm đã vá trong 10 file unstaged WIP), không tính tính năng mới chỉ nằm trên tài liệu thiết kế (`docs/design/`), và tách bạch rõ các hạng mục chủ đích trì hoãn/quyết định kiến trúc trong `docs/decisions.md` (`DR-1..DR-18`). Mọi nhận định đều gắn tham chiếu `path:line` đã kiểm chứng.

---

## 1. Tóm tắt điều hành (Executive Summary)

### 1.1. Bức tranh hiện tại & tiến độ qua 6 mốc audit

| Chỉ số | Lần 1 (`cd3b74d`) | Lần 3 (`52010ad`) | Lần 4 (`9847bf9`) | Lần 5 (`c60f481`) | Hiện tại (`HEAD e2d9036`) | Ghi chú |
|---|---:|---:|---:|---:|---:|---|
| **UI Framework & Nền tảng** | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, macOS | `gpui-kit`, **macOS-only** (`DR-9`) | Linux/Windows desktop chủ đích hoãn (`DR-9`), remote desktop hoãn (`DR-12`) |
| **Quy mô `app/src/`** | 42 file · ~25.174 LOC | 57 file · 42.969 LOC | 57 file · 43.864 LOC | 59 file · 47.707 LOC | **68 file · 68.265 LOC** *(WT: 68.303)* | +9 file mới: `scripts.rs`, `net_settings.rs`, `identity/{passkeys,captcha}.rs`, `global_search.rs`, `project_settings.rs`, `issue_forms.rs`, `scan_launch.rs`, `pack_export.rs` |
| **Top-level Tool Tabs** | 13 (+`Identity` WIP) | 14 (12/14 rời) | 14 (12/14 rời) | 14 (12/14 rời) | **15 tab (13/15 rời)** | Thêm **`Scripts`** (`tools.rs:30-44`); hỗ trợ ẩn/đổi thứ tự/pin-to-front + **24 custom hotkeys** (`Settings › Shortcuts`) |
| **Độ phủ Daemon RPC (Desktop)** | **66 / 197 (33,5%)** | **115 / 199 (57,8%)** | **115 / 199 (57,8%)** | **127 / 204 (62,3%)** | **196 / 230 (85,2%)** | **+69 RPC mới nối** (+26 RPC mới ở daemon); thêm 10/34 RPC còn lại chỉnh được qua `config.set` (`net.*`/`pool.*`) → phủ thực tế >89% |
| **Độ phủ Namespace (44)** | 6F · 11P · 23U *(40)* | 12F · 16P · 12U *(40)* | 12F · 16P · 12U *(40)* | 14F · 16P · 10U *(40)* | **29 Full · 10 Partial · 5 Zero (44)** | **0 namespace chỉ qua `config.set`**; 5 namespace 0% chủ yếu có thay thế gRPC/async (`authz`, `daemon`, `session`, `otp`, `out`) |
| **`job.start` Kinds từ UI** | 3 / 6 | 4 / 6 | 4 / 6 | 5 / 7 | **8 / 8 (100%)** | Đủ trọn bộ: `crawl`, `scan`, `intruder`, `ws_intruder`, `sequencer`, `script`, `authz`, **`authz_live`** |
| **Scanner Engine (`kage-scan`)** | 48 active / 86 rules | 48 / 86 | 48 / 86 | 52 active (91) + 19 passive (111) | **52 active (91 rules) + 19 passive (111 rules)** | 163 mục `scan.rules`; thêm **`browser.trace`** thật cho DOM checks (`dom-xss`, `dom-redirect`, `postmessage`) |
| **CLI & MCP Contract (`crates/kage/`)** | *(chưa audit)* | *(chưa audit)* | 18 file · 6.054 LOC · 199 RPC | 18 file · 6.455 LOC · 204 RPC | **18 file · 6.866 LOC · 230 RPC** | **0 RPC bị shadow**; đóng sạch 8 lỗi lần 5; MCP **99 core (+6=105) / 230 all (+6=236)**; phát hiện 5 độ lệch mới nhỏ (Mục 4.7) |

### 1.2. Bước nhảy vọt toàn diện trong `5a1796f..e2d9036` (27 commit, +37.174 / -3.555 LOC)

1. **Đóng gần như toàn bộ P1 & phần lớn P2 của Roadmap lần 5 — Độ phủ RPC nhảy từ 62,3% → 85,2% (`196/230`) và `job.start` đạt 100% (`8/8`)**:
   - **Active Scan, Issue Triage & Reporting (`scan_launch.rs`, `issue_forms.rs`, `shell.rs`, `dashboard.rs`):** Ra mắt wizard **`New scan…`** (`job.start kind=scan`, chọn 52 built-in checks hoặc custom file/inline Rhai, strength/threshold/persona/browser/RPS/pool), **triage đầy đủ (`issue.set`)** kèm multi-select `⌘-click` & bulk `Set state`, tạo **Manual Issue (`issue.add`)**, **Export Report 5 định dạng (`issue.report`: HTML, Markdown, SARIF, JSON, PDF qua headless browser)**, và nút Pause/Resume + cấu hình inline cho **Live Audit / Live Capture** trên Dashboard (`config.set scan.passive`, `scan.passive_scope`, `proxy.capture`).
   - **Top-level `Scripts` Workbench (`scripts.rs`, 1.940 LOC + `hooks.rs`):** 6 sub-tab tập trung: **Exec REPL** (streaming gRPC `Exec` + Reference sidebar + `Run as scan check…`), **Script Jobs** (`job.start kind=script`), **Snippets** (`snippet.*` 4/4, chạy custom scan check trực tiếp), **Environments (`{{env:NAME}}` / `{{env:ENV/NAME}}`)** (`environment.*` 5/5), **Hosted Files** (`file.*` 4/4), và **Hooks & Live Taps** (`hook.*` 5/5 + `tap.*` 3/3 + DR-5 `local_rpc` status pill).
   - **Global Search (`⌘⇧F`, `global_search.rs`, 606 LOC):** Tìm thống nhất 4 nguồn: **Exchanges** (`history.search` + regex + side + scope + phân trang), **Issues**, **Organizer**, và **Notes** (`history.ls q=note:…`).
   - **Proxy, History & MessageView nâng chuẩn công cụ chuyên nghiệp (`message.rs`, `proxy.rs`, `history/table.rs`, `match_replace.rs`):**
     - `MessageView`: thêm **Editable Inspector** (sửa hai chiều Query, Headers, Request Cookies, Form body trong Raw mode), **Editable Hex** (UTF-8), tab **Render** (trích văn bản + link an toàn `pretty::html_text` + `"Open in browser"`, `DR-16`), lexer `GraphQL` & `Proto`.
     - `HTTP History`: thêm 3 cột **`Protocol` / `TLS` / `IP`** (`16 cột`, thêm `proto:`/`ip:`/`tls:` trong `kage-query`), **ẩn/hiện & kéo thả đổi thứ tự cột** (lưu bền `ViewPrefs.columns`), **Saved Filter Presets**, **`⌘A` Select All**, **xóa từng exchange lẻ (`history.rm --ids`)**, context menu thêm `Active scan…` / `Report issue…` / `Export .kpack…`, và nút **`Open event stream`** (SSE) sang WS History (`WS | SSE | All`).
     - `Match & Replace`: thêm **7 Built-in Presets**, **7 loại action có cấu trúc mới** (gồm **Map local `respond`** chọn file ≤10 MiB & **Map remote `set_target`**), matcher header/body và cho sửa rule `Sensitive`.
   - **Repeater, gRPC/GraphQL & Intruder đạt parity sâu (`repeater.rs`, `api_client.rs`, `intruder.rs`):**
     - `Repeater`: **Tab Groups**, **kéo thả đổi thứ tự tab**, **`Send group` (`http.send_group`: `sequence` / `parallel` / `single_packet`)**, **Follow Redirects** (`never`/`on_site`/`in_scope`/`always`), **Named Fingerprint Profiles (`http.profiles`)** cho cả HTTP & WS Repeater; `gRPC`/`GraphQL` có **Schema Browser tree**, `.pb` `FileDescriptorSet`, `Encoding`, **`graphql.recover`** (`4/4`), `import: true`, `Cancel`, `⌘F`, syntax highlight.
     - `Intruder` (3.984 LOC): **9 payload generators** (+`Runtime file`, `Dates`, `Brute forcer`, `Bundled wordlist` `intruder.wordlists`), **per-set processing** + **`skip:REGEX`**, **Resource Pool (`pool.ls`)**, **Grep-Match / Grep-Extract**, **Follow Redirects & Retries**, gỡ trần 5.000 dòng → phân trang **200.000 dòng** + Filter bar + Context menu + **Baseline Diff** + Export CSV/JSON + Rename/Duplicate/Close tab.
   - **Toàn bộ 6 Core Utilities & 8 Identity sub-tabs + Browser CDP (`19/21`):**
     - `Decoder` (**104 ops** qua `codec.ops`, `OpForm` typed args, **`codec.unbake`**, Hex editing, Saved Recipes, Send to Repeater/Comparer); `Comparer` (**Side-by-Side Sync Scroll** `DiffElement`, Words/Lines/Bytes, Ignore WS/case/headers, Prev/Next); `Sequencer` (**Entropy & Bit `BarChart` + FIPS 140-2 table**, 5 token locations, `From history`, Pause/Resume/Analyze-now, Export); `Collaborator` (`oast.ls` Payloads pane, `oast.get`, custom labels/count, Request/Response tabs, Clear/Export); `Logger` (`All history`, 11-tool filter, Presets, Capture filter, Clear/Export, **`Audit log` `audit.ls`**); `Organizer` (9 màu, Tags, **`collection_set`**, item search, CSV/JSON Export).
     - `Identity`: lên **8 sub-tab** — thêm **`Passkeys` (`passkey.*` 9/9)**, **`Captcha` (`captcha.*` 4/4)**, **`Authz Live` (`authz_live`) + Matrix Inline Diff + Accounts + Pagination**, **`Secrets` Reveal (`secret.get`) + `vault.seal`/`unseal`**, **`Accounts` `account.otp_set` + QR image + FUJIN `vault.import`**, **`Mail` `mail.wait` + Unmatched (`all: true`)**, **`Personas` Edit-in-place + Login Macros + `refresh_on`**, **`Recorder` step editor**.
     - `Browser` (**19/21 RPC**): thêm **6 Profile Sections** (Overview, Cookies + `set_cookies`, Storage, Console `eval`/`cdp`, Screenshot `shot`, WebAuthn + linked passkeys) & **`Engine…`** (`engine_check`/`engine_install`).
   - **Settings, Runtime Listeners, Project & Shell (`settings.rs`, `net_settings.rs`, `project_settings.rs`, `pack_export.rs`, `actions.rs`):**
     - **11 trang Settings** (+`Project` & `Shortcuts`): **Runtime Listeners (`listen.*` 3/3, 7 loại)**, **mTLS Client Certs CRUD (`net.cert_add`/`rm`, PEM/PKCS#12/PKCS#11)**, **Promote Temporary Project ra đĩa**, **Linked Projects (`links.toml`)**, **Auto/Manual Backup (`pack.backup`)**, **Export `.kpack` (`pack.export`)**, **Import Burp XML (`import.burp`) & mitmproxy (`import.mitm`)**, **24 Custom Hotkeys**, và **Ẩn/Đổi thứ tự/Pin Top Tabs**.
   - **CLI / MCP / Daemon Contract (`c11e8c9`, `d0041e6`, `b33cde2`):** Đóng sạch 8 lỗi lần 5 (`rewrite.test` chuyển `Reads` + `.escalates("reveal")`, `issue.report` dùng `.dynamic_effect`, `history.rm` thêm `--ids`, `domain::globals()` hỗ trợ trailing `--remote`/`--token-file`/`--project`, `oast listen` vào `local_verb`, `plan`/`show --proto` tôn trọng `--remote`, `--set-header`/`--sets` không cắt nhầm dấu `,`, `kage ls` thêm `--q-opts`/`--no-count`, MCP `core` thêm `rewrite`/`hook`/`persona`/`out` + `kage://out/{id}` + validate `--tools`).

### 1.3. 3 nhóm khoảng trống & rủi ro thực tế CÒN LẠI (đã tách bạch khỏi `DR-7..DR-18`)

1. **Cụm bug chức năng mới phát sinh trên khối code mới (~22k LOC trong 27 commit — chi tiết Mục 6.3)**:
   - **2 lỗi `ro=true` gửi vào `call_guard()` vẫn sót** (dù 10 file unstaged WIP đã vá 4 điểm `issue.set`, `pack.export`, `issue.report`, `persona.set`): `Sequencer › From history` (`sequencer.rs:533`) luôn fail `read_only`, và `Login Recorder › Save to persona` (`identity/recorder.rs:564`) gọi `persona.show reveal:true` trên RO session nên **âm thầm xóa sạch `headers`/`jar`/`refresh_on`/`logged_in`/`logged_out`** của persona có sẵn!
   - **Global Keystroke Hijack** (`project_settings.rs:101-110`): bấm `Record` ở `Shortcuts` rồi đóng Settings/đổi trang không hủy `recording`, khiến phím tiếp theo ở bất kỳ đâu bị nuốt và gán đè hotkey; `Settings › Reset preferences` (`settings.rs:333-347`) không gọi `rebind(cx)` hay reset `ViewPrefs`.
   - **Cancel / Concurrency / State Leaks:** `Repeater › Send group` không hủy được (`repeater.rs:1839-1845, 2465`), `Discover › recurse` ghi đè `self.recurse_task` hủy lẫn nhau khi ≥2 job xong cùng lúc (`discover.rs:408, 496-504`), `MessageView` kẹt `Mode::Render` trên non-HTML & `is_html()` lỗi CRLF (`message.rs:810-817, 899-907`), `Browser` `clear_inspect()` để sót dữ liệu profile cũ (`browser.rs:268-275`), Event Log unread dot kẹt `false` lúc mở app (`desktop.rs:677, 737`), và rò state chéo project trên `reset_live()` (gồm `secrets.rs:208-225` không xóa `revealed` plaintext!).
2. **Khoảng trống tính năng thực sự còn lại (ngoài phạm vi hoãn của `DR-7..DR-18`)**:
   - **Desktop UI — 34 / 230 RPC chưa nối trực tiếp (14,8%):** Chỉ còn khoảng **6–8 hạng mục ROI rõ rệt**: **CA Certificate Export & OS Keychain Trust UI** (`kage ca` có, UI 0%), **Structured Tables cho `net.*` & `pool.*` CRUD** (hiện `net.routes`/`pass`/`ca`/`pools` là raw text), **`out.read` trong `Scripts › Exec`** (xem kết quả >16 KiB bị spill), **Dashboard `Audit items` + bấm mở `Recent requests`** (hiện vẫn JSON thô + dòng tĩnh), **Editable Inspector cho JSON/Multipart/Start-line/JWT** & **Binary Hex Editor**, **Authz Pause/Resume/URL+Method/Verdict filter**, và **Site Map `MapNode.n`/`m` + `Crawl paths` + filter bar**.
   - **CLI / Daemon Contract — 5 độ lệch nhỏ mới phát sinh (chi tiết Mục 4.7):**
     - `skills/kage/SKILL.md` chưa cập nhật **10 năng lực mới** (`history.rm --ids`, `http.send_group`, `http.profiles`, `listen.*`, `intruder.wordlists`/`wordlist:`, `import.burp`/`mitm`, `authz_live`, `issue.report --format pdf`, `oast.get`, `pack.backup`).
     - `kage plan` (`plan.rs:213-229`) chấp nhận `kind: authz_live` ở `plan check` nhưng `plan run` sẽ **treo tới hết deadline 60m rồi exit 8** vì `authz_live` không tự kết thúc.
     - `kage --remote ADDR <external-verb> --token-file PATH` lỗi sai `missing token` vì `main.rs:312` đọc `cli.token_file` trước khi `domain::globals()` tách trailing `--token-file` (`main.rs:334`).
     - `domain::is_set_spec()` (`domain.rs:186-193`) thiếu tiền tố generator mới **`wordlist:`** (`payloads.rs:65`).
     - `README.md:148` ghi đúng `--upstream-h3 alt-svc|force` nhưng `crates/kage-daemon/src/cli.rs` không nêu rõ 3 giá trị `off|alt-svc|force` trong doc comment (và `README.md` chưa nhắc runtime `listen.*`, `import.burp`/`mitm`, `pdf` report).
3. **Các hạng mục Burp/Caido KHÔNG triển khai theo Quyết định Kiến trúc (`docs/decisions.md` `DR-7..DR-18`)**:
   - Đã chốt không làm / hoãn dài hạn (không tính là thiếu sót cần bám đuổi ở P0–P2): **Plugin SDK & Marketplace (`DR-7`)**, **In-App AI Copilot/LLM Chat (`DR-8`)**, **Desktop Linux/Windows (`DR-9`)**, **Windows CLI/Daemon (`DR-10`)**, **Browser Web UI (`DR-11`)**, **Desktop Remote Daemon (`DR-12`)**, **Multi-user Realtime & RBAC (`DR-13`)**, **PCAP Import (`DR-14`)**, **Nuclei/BChecks/ZAP formats (`DR-15`)**, **Embedded WebView HTML Render (`DR-16`)**, **DOM Invader Interactive Panel (`DR-17`)**.

---

## 2. Ma trận đối chiếu chi tiết theo 16 phân hệ (Kage Desktop vs Burp vs Caido)

> Ký hiệu trạng thái Kage Desktop: `✅ Có` · `🟡 Một phần` · `❌ Thiếu (Backend có)` · `⛔ Thiếu (Cả UI & Backend)` · `🔒 Chủ đích hoãn (DR-*)`

### 2.1. Nền tảng, Kiến trúc, Cửa sổ & Remote Mode

| Tính năng | Burp Suite Pro | Caido | Kage Desktop (Thực tế) | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Cross-platform (macOS / Linux / Windows) | ✅ Đủ 3 OS | ✅ Đủ 3 OS + Web | 🔒 **macOS-only (`DR-9`)** | `app/src/main.rs:1-18`; CLI & `kaged` chạy Linux + macOS (`DR-10`) |
| Client-Server / Remote Headless Instance | 🟡 Burp Enterprise / CLI | ✅ Native `caido-cli` + Desktop/Web remote | 🟡 **CLI có `--remote`; Desktop UDS-only (`DR-12`)** | `kage --remote HOST:PORT --token-file` qua SSH tunnel (`client.rs:110-195`, `control.rs:68-70`); Desktop cố ý chỉ nối UDS local (`connection.rs:114`, `DR-12`) |
| **Multi-window / Detach Tab** | ✅ Detach mọi tool/tab | ✅ Nhiều cửa sổ/tab | ✅ **Hoàn thiện (13/15 tool)** | `tools.rs:30-44`, `tool_window.rs:30-235`: tách được **13/15 tool** (+`Scripts`; chỉ trừ `Dashboard` & `Target`), đồng bộ `DefaultBrowser`/`Intercept`/Repeater/`oast_unseen` |
| Multi-instance mở song song nhiều project | ✅ | ✅ Multi-workspace | ✅ Có | Session keyed `desktop:<pid>` (`daemon.rs:23-26`), mỗi instance giữ PID lease riêng |
| Auto-reconnect & quản lý vòng đời daemon | — (monolith) | ✅ | ✅ Có | `connection.rs:137-162` backoff 1–15s, overlay `Daemon details` có Restart/Stop |

### 2.2. Launcher, Project & Workspace Management

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Temporary project vs Disk project | ✅ | ✅ | ✅ Có | 2-step wizard `RadioGroup` (`launcher.rs:551, 739, 786`), tự dọn temp dir khi đổi project/thoát; Launcher Step 2 thêm ô `Passphrase` cho `.kpack` có secrets (`launcher.rs:56, 827-837`, `live.rs:569-622`) |
| **Save / Promote Temporary project ra đĩa** | ✅ Save copy of project | ✅ | ✅ **Mới có (`Settings › Project`)** | `project_settings.rs:64-77, 266-349, 418-442`: dừng temp daemon, copy cây thư mục, mở disk daemon & nhớ vào recent *(lưu ý bug `self.ops` race, Mục 6.3)* |
| Recent projects: tìm kiếm, xóa khỏi list, đổi tên | ✅ | ✅ | 🟡 Cơ bản | Tối đa 20 project (`preferences.rs:373`), cột `"Last opened"` tĩnh không sort (`launcher.rs:479-573`), không filter/remove/rename |
| **Export / Auto-Backup project archive (`.kpack`)** | ✅ Auto-backup + Save copy | ✅ Export/Import | ✅ **Đủ Export (`pack.export`) + Backup (`pack.backup`) + Import (`pack.import`/`show`)** | `pack_export.rs:1-282` (hosts/exchanges/issues/scope/accounts/encrypted secrets); `Settings › Project` cấu hình `backup.interval_min`/`keep` + `Back up now` (`project_settings.rs:226-245, 386-394`). Thiếu UI xem trước manifest `pack.show` khi import & chọn lẻ `issue_ids` khi export |
| **Linked Projects (`@project` / `links.toml`)** | — | — | 🟡 **CRUD & Switch (`Settings › Project`)** | `project_settings.rs:28-60, 131-224, 357-417`: Add/Remove/Open trực tiếp `<data>/links.toml`; chưa có UI duyệt read-only `@NAME` ngay trong project hiện tại |
| **Import lưu lượng ngoại (HAR / Burp XML / mitmproxy / API Specs)** | ✅ HAR / Burp XML / API | ✅ HAR | ✅ **Đủ 4 định dạng (`import.*` 4/4)** | `transfer.rs:202-272`, `actions.rs:522-527`: HAR, **Burp Suite XML (`import.burp`)**, **mitmproxy flows (`import.mitm`)**, và 5 loại API Spec (`import.spec`). PCAP chủ đích hoãn (`DR-14`) |

### 2.3. Shell, Điều hướng, Command Palette, Global Search & Phím tắt

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Ẩn / Hiện / Sắp xếp lại / Pin Top Tabs** | ✅ Hide/Reorder/Pin | ✅ Customizable sidebar | 🟡 **Có menu chuột phải (chưa drag-reorder)** | `shell.rs:1903-1979`, `preferences.rs:219-222, 308-356`: `Open in new window`, `Move left`/`right`, `Pin to front`, `Hide tab`, `Show all tabs`, lưu bền `desktop.toml`. Chưa kéo thả tab & `Pin to front` chỉ đẩy lên vị trí 0 |
| **Command Palette (`⌘K`)** | ✅ | ✅ Rich palette | ✅ Rất mạnh (**54–55 lệnh tĩnh + dynamic**) | `actions.rs:576-672`: thêm `Scripts › …`, `Search everything…`, `Import Burp/mitmproxy`, `Export report/pack`, `New issue`, dynamic Hosts/Issues/Jobs/Repeater tabs, badge shortcut tự cập nhật theo `keymap` |
| **Global Search xuyên suốt mọi tool (`⌘⇧F`)** | ✅ `Locator` + Project Search | ✅ `Search` (HTTPQL) | ✅ **Mới ra mắt (`global_search.rs`, 606 LOC)** | Tìm thống nhất **Exchanges (`history.search` + regex + side + scope + phân trang)**, **Issues**, **Organizer**, và **Notes** (`history.ls q=note:…`). Chưa có chế độ `kage-query` trong Global Search, chưa preview inline, chưa tìm WS frames/Repeater/Collaborator/Scripts, bấm Organizer chưa chọn đúng item (`desktop.rs:606-608`) |
| **Keyboard Shortcuts & Tùy chỉnh Hotkeys** | ✅ Settings › Hotkeys | ✅ Settings › Shortcuts | ✅ **24 phím tắt tùy biến (`Settings › Shortcuts`)** | `actions.rs:89-249`, `project_settings.rs:100-110, 445-558`: Record/Clear/Reset cho 15 tab (`⌘1…⌘9`, `⌥⌘1…⌥⌘6`) + 9 hành động shell. Per-view keys (`⌘R`/`⌘I`/`⌘F`/`⌘A`/etc.) vẫn hardcode; thiếu phát hiện trùng phím & `Reset all` *(còn bug `recording` hijack, Mục 6.3)* |
| Event Log & All Issues Drawers | ✅ Dashboard / Popout | ✅ Logs / Findings | ✅ Tốt (2 lỗi cũ + 1 lỗi mới) | `oast_unseen` với Collaborator rời **đã sửa** (`desktop.rs:1241-1250`). Còn: UTC vs Local (`shell.rs:627` vs `:821`), `e.kind` case-sensitive (`events.rs:102`), unread dot kẹt `false` lúc mở app (`desktop.rs:677, 737`), cap 500 dòng, thiếu Export Event Log |

### 2.4. Universal HTTP & Frame Message Editor, Viewer & Inspector (`message.rs`, `inspector.rs`, `pretty.rs`, `highlight.rs`, `find.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Pretty-print đa định dạng** | ✅ JSON, XML, HTML, JS, CSS, GraphQL, Multipart | ✅ JSON, XML, HTML, GraphQL, JS | ✅ Tốt (`PRETTY_MAX = 2 MiB`) | `pretty.rs:20-47`: JSON, GraphQL, XML/HTML/SVG, JS, CSS. Vẫn thiếu Multipart/Form/YAML/JWT & còn 2 lỗi cũ (`</script>` trong chuỗi `:352-365`, JS minify sau license comment `:426-430`) |
| **Syntax Highlighting** | ✅ HTTP + nhiều ngôn ngữ | ✅ CodeMirror | ✅ **Thêm lexer `GraphQL` & `Proto`** | `highlight.rs:74-75, 113-202, 353-368`: thêm `Lang::Graphql`, `Lang::Proto` & vá start-line leading space. `syntect` vẫn sync UI thread, cắt 32 KiB / dòng >2 KiB, `%s` false positive (`:413`) |
| **HTTP & WebSocket Frame Inspector Side Panel** | ✅ **Sửa hai chiều** + JWT + H2 | ✅ Decode/Encode + Inspector | 🟡 **Đã sửa hai chiều 4 mục HTTP (còn thiếu JSON/Multipart/JWT/WS)** | `message.rs:145-154, 971-1060, 1869-2029` + `httpx.rs:535-801`: inline **Edit/Add/Remove** cho **Query, Headers, Request Cookies, Form-urlencoded body** trong Raw mode + Selection auto-decode/Apply. **Vẫn chỉ đọc:** JSON/Multipart body, Start-line Attributes, `Set-Cookie`, WS frames; thiếu JWT/XML (`inspector.rs` không đổi) |
| **WebSocket Frame Mode (`Pretty`/`Raw`/`Hex`/`Find`/`Inspector`)** | ✅ WS Viewer | ✅ WS Replay viewer | ✅ Đầy đủ | Dùng chung trong WS/SSE History, WS Repeater, Intercept WS & WS Intruder `WsTranscript` |
| **HTML Render / Browser Preview** | ✅ Render tab (embedded) | ✅ View in Browser | ✅ **Tab `Render` (text/links + Open in browser, `DR-16`)** | `message.rs:84-100, 952-969, 2214-2220` + `pretty.rs:541-707`: trích văn bản + `Links:` an toàn không chạy script + nút `"Open in browser"`; WebView nhúng chủ đích hoãn (`DR-16`) *(còn bug sticky `Mode::Render` & CRLF `is_html()`, Mục 6.3)* |
| **Hex Editor** | ✅ Sửa byte nhị phân tùy ý | 🟡 Hex viewer | 🟡 **Sửa Hex UTF-8 trên editable HTTP** | `message.rs:106-143, 894-896, 934-949`: nhập hex pairs + `Apply`, nhưng **chỉ cho phép UTF-8** (không sửa byte nhị phân tùy ý), thiếu cột offset/ASCII, và vẫn chỉ đọc trên read-only/WS (`HEX_MAX = 256 KiB`) |
| **Auto-update Content-Length & Re-encode** | ✅ | ✅ | ✅ Đủ Repeater, Intruder & Intercept | Chỉ `Snippet::Raw` vẫn hardcode `update_length = true` (`httpx.rs:235-237`) |
| **In-editor Context Menu, Find/Replace & Notes/Custom Actions** | ✅ Đủ + Notes + Bambda Actions | ✅ Đủ + Notes + Workflows | 🟡 Context menu & Find tốt; chưa có Notes/Custom Actions rail | `message.rs:1770-1822` vẫn thiếu Send to Organizer/Sequencer/Authz/Scan/Scope; chưa chọn `.pb` schema trong `MessageView` (`:1144`); `find.rs` giữ nguyên |

### 2.5. Proxy — Intercept (`app/src/proxy.rs`, `crates/kage-proxy/src/intercept.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Intercept On/Off, Forward/Drop, Multi-item Queue | ✅ | ✅ | ✅ Đồng bộ đa cửa sổ | Split buttons `Forward ⌄` & `Drop ⌄`, bảng Held 9 cột |
| Per-phase rules (`Req`/`Resp`/`WS` + `--ws-dir`) | ✅ | ✅ HTTPQL | ✅ 3 phase + WS Direction | Vẫn chưa có matcher Status chuyên biệt (ngoài Rhai) cho Response (`proxy.rs:2389-2547`); `icpt.show`/`sources` vẫn chưa nối |
| `Update Content-Length`, `Re-encode`, `icpt.annotate`, WS Frame Mode | ✅ | ✅ | ✅ Hoàn chỉnh end-to-end | `proxy.rs:1751-1800, 2163`; `Action ▾` menu (`:2000-2049`) vẫn thiếu Send to Organizer/Sequencer/Authz |

### 2.6. Proxy — HTTP History & Filtering (`app/src/history/`, `crates/kage-query/`, `live.rs`, `traffic.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Bảng ảo hóa + Resize + Typed Sort + Ẩn/Hiện & Đổi thứ tự cột** | ✅ Đủ + lưu độ rộng | ✅ Đủ | ✅ **16 cột (+`Protocol`, `TLS`, `IP`), kéo thả & ẩn/hiện cột lưu bền** | `history/table.rs:82-84, 590-608, 868-887, 1287-1299, 2426-2474`, `proxy.rs:75-77`: `col_movable(true)` + menu `Columns` lưu `ViewPrefs.columns`. *(Chưa lưu độ rộng pixel từng cột; `Col::Ip` sort theo chuỗi `:215`)* |
| **Query Language (`kage-query`) & Full-text Header/Body Search** | ✅ Search + Bambda | ✅ HTTPQL | ✅ **30 keys (+`proto:`, `ip:`, `tls:`) + `All history` tự làm mới khi đổi scope** | `crates/kage-query/src/lib.rs:656-696`, `history/filter.rs:180`, `history/table.rs:1088-1114, 1889-1900`: `ServerSearch` tự reload theo `scope_rev` và tự retry khi reconnect |
| **Saved Filter Presets** | ✅ Bambda library | ✅ Filter Presets | ✅ **Mới bổ sung (`proxy.rs:1309-1419`)** | Dropdown `Presets` lưu/chọn/xóa vào `ViewPrefs.filter_presets` *(chưa gộp biểu thức `rhai_filter`)* |
| **Multi-select (`⌘A`), Bulk Actions & Xóa Exchange lẻ** | ✅ Đủ | ✅ Đủ | ✅ **Đã có `⌘A` & `Delete` từng exchange (`history.rm --ids`)** | `history/table.rs:561-587, 790-817, 2493-2540`: chọn tất cả, xóa 1 hoặc N exchange lẻ đồng bộ live qua `Removal::Ids`. Còn thiếu: `Remove from scope` (`scope.rm`), bulk Export HAR cho selection (hiện mới có Export `.kpack` cho selection `:649-660`) |
| **Context Menu giàu tính năng + SSE jump** | ✅ Đủ | ✅ Đủ | ✅ **18+ mục (+`Active scan…`, `Report issue…`, `Export .kpack…`, `Open event stream`)** | `history/table.rs:649-681, 2712-2742`; vẫn thiếu `Remove from scope` & `View in Browser` |
| **Highlight, Notes, `Edited` + `Rewrite trace (n)`, Push `rows: true`** | ✅ | 🟡 | ✅ Hoàn chỉnh | Push tức thời (`live.rs:462`), đồng bộ `history-annotate` & `history-rm` (ids/hosts/all) |

### 2.7. Proxy — WebSockets & SSE History + WS Repeater (`websocket.rs`, `proxy.rs`, `ws_repeater.rs`, `ws_transcript.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **WS & SSE History (`ws.ls --all` paging + `kind` filter)** | ✅ WS (không tách SSE) | ✅ WS | ✅ **Hỗ trợ cả WS & Server-Sent Events (`WS \| SSE \| All`)** | `proxy.rs:494-495, 2963, 3056-3060, 3410-3412`, `websocket.rs:29-32, 87-104`: hiển thị `[SSE]`, trường `event`/`event_id`/`retry`, 200 socket/page + 1.000 msg/page, `ws.close` cho WS, `MessageView` `frame_mode` |
| **Persistent WS Repeater (`ws.open`/`ws.send`/`ws.close`)** | ✅ Đủ | ✅ WS Replay | ✅ **Đạt chuẩn Burp Pro + Named Fingerprints (`http.profiles`)** | `ws_repeater.rs:50-52, 980-998`: Connect/Disconnect/Reconnect/Cancel, `To server`/`To client`, 5 loại frame, Persona/Hooks/Named Fingerprint profile, `frame_mode`. Vẫn thiếu: sửa handshake headers trên tab `from` trước Reconnect (`:134-144`), kiểm tra RFC 6455 close code phía UI (`:110-118`), thanh tìm kiếm message trong WS Repeater |

### 2.8. Proxy — Match & Replace (`match_replace.rs`) *(Hooks đã chuyển sang `Scripts › Hooks`)*

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Structured Match & Replace + Presets + Map Local / Map Remote** | ✅ Đủ + presets | ✅ Groups + Scope + Map Local/Remote | ✅ **Thêm 7 Presets, 7 Action mới (Map local/remote) & Rich Matchers** | `match_replace.rs:83-139, 195-207, 272-280, 1003-1048, 1332-1452, 1611-1619`: Strip CSP/HSTS, Set UA, Disable caching, Unhide inputs, Map local (`respond` + file ≤10 MiB), Map remote (`set_target`), `set_body`/`set_method`/`set_path_query`/`set_status`, matcher header/body, sửa rule `Sensitive`, dry-run `rewrite.test` HTTP & WS (`6/6 rewrite.*`). Thiếu preset CORS; rule nhiều action vẫn sửa JSON thô |

### 2.9. Target — Site Map, Scope, Discover & Issue Definitions (`sitemap.rs`, `shell.rs`, `discover.rs`, `issue_defs.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Site Map 3-Pane + Context Menu** | ✅ 3-pane + Issue dots + menu | ✅ Sitemap tree + scope | 🟡 **Đã lên 3-pane (Tree \| Contents \| Issues) + 8-mục Context Menu** | `sitemap.rs:289-385, 464-505, 576-624`: thêm pane `Issues (N)` + menu `Add/Exclude scope`, `Active scan…`, `Crawl from here`, `Discover content here`, `Copy URL`, `Export HAR…`, `Export host .kpack…`. **Vẫn thiếu:** render `MapNode.n`/`m` (`:54-55`), severity dots trên tree, 4 cột `Note`/`Edited`/`Proto`/`IP` (`:36-46`), filter bar (chỉ `In-scope only`), `Crawl paths` view, Delete branch *(lỗi context menu lấy `v.selected` thay vì dòng vừa right-click, Mục 6.3)* |
| **Scope Editor, Live URL Tester (`scope.check`) & Audit (`scope.audit`)** | ✅ Basic + Advanced | ✅ Named Presets | ✅ **Đủ `6/6 scope.*` (+Live URL Tester & Recent changes)** | `shell.rs:160-177, 1689-1810`: test URL ngay trong tab Scope + bảng lịch sử thay đổi `scope.audit`. Chưa có Burp Advanced regex hay Caido Named Scope Presets |
| **Issue Definitions & Alert Filters (`scan.*` 6/10)** | ✅ Target › Issue definitions | ✅ Rule catalog | ✅ **Đầy đủ (`issue_defs.rs`, 642 LOC)** | 163 mục `scan.rules`, enable/disable, Alert Filters CRUD, thêm ghi chú `Requirements` cho 3 browser-traced DOM checks (`:463-472`) |
| **Crawler & Content Discovery (`Discover`)** | ✅ Crawl + Content Discovery | 🟡 Plugins / Automate | ✅ **Overhaul lớn (Multi-seed, SPA, 3 nguồn Wordlist, Recursive Depth 0..3, Pause/Cancel/Restart)** | `discover.rs:1-1305`: Crawl đa seed + SPA + submit forms + avoid regex + RPS/Pool/Persona; Content discovery 3 nguồn (`Typed`, `Bundled` `intruder.wordlists`, `Hosted` `file.ls`) + Extensions + **đệ quy sâu 0..3** (`MAX_CHILDREN=20`) + Pause/Resume/Cancel/Restart inline + `Hide 404`. Thiếu status allow/deny, soft-404 calibration, context menu kết quả, Crawl `Browser profile` vẫn text box (`:961`), cap 5.000 dòng (`:413, 537`) *(còn bug `recurse_task` bị ghi đè, Mục 6.3)* |

### 2.10. Repeater / Replay (`repeater.rs`, `api_client.rs`, `ws_repeater.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Multi-tab + Tab Groups + Drag Reorder + Persistence + History** | ✅ Đủ | ✅ Replay Collections | ✅ **Đầy đủ 4 loại tab + Tab Groups + Drag Reorder** | `repeater.rs:108-113, 647-729, 1391-1492, 2073-2188`: nhóm tab thu gọn `<group> (N)` cho mọi loại tab, kéo thả đổi thứ tự & chuyển nhóm, lưu `_desktop/repeater.json`. Thiếu thao tác rename/color/delete cấp nhóm |
| **Send Group (`Sequence` / `Parallel` / `Single-Packet Attack`)** | ✅ Single-Packet Attack | 🟡 Plugins | ✅ **Mới bổ sung (`http.send_group`)** | `repeater.rs:692-715, 1495-1607, 2466-2508`: gửi ≥2 HTTP tab trong nhóm theo 3 chế độ *(chưa chuyển tiếp `hooks`/`fingerprint`/`follow_redirects`, và còn bug nút `Cancel` không hủy được `group_task`, Mục 6.3)* |
| **Protocol (`H1/H2/H3`), Named Fingerprint (`http.profiles`), Persona, Hooks, Follow Redirects** | ✅ Đủ | ✅ Đủ | ✅ **Đã có Follow Redirects & Named Fingerprint Profiles** | `repeater.rs:53-54, 214-228, 1813-1816, 2607-2647`: Redirects `never/on_site/in_scope/always`, dropdown `http.profiles`. Thiếu ô chỉnh `max_redirects` (cố định 10) & hop-by-hop viewer |
| **Inline Response Diff & Reflections Highlight** | ✅ Đủ | 🟡 Plugins | ✅ Đạt chuẩn Burp Pro | Inline `Diff` (`diff` RPC) + `Reflections (N)` đủ 8 nguồn |
| **gRPC & GraphQL Repeater tabs (`api_client.rs`, 1.652 LOC)** | ✅ GraphQL + gRPC ext | 🟡 GraphQL + plugins | ✅ **Đạt chuẩn toàn diện (`grpc.*` 4/4, `graphql.*` 4/4)** | **gRPC:** offline `.pb` `FileDescriptorSet`, `Encoding` (`identity`/`gzip`/`deflate`/`zstd`), **Schema Browser tree**, `Cancel`, `⌘F`, highlight `proto` *(thiếu Persona/Hooks/Timeout config)*. **GraphQL:** **`graphql.recover`**, **`Import operations`**, **Schema Browser tree** (click sinh template), `Cancel`, `⌘F`, highlight `graphql`, **đã sửa lỗi raw JSON quotes** (`:1423-1448`) *(thiếu Timeout/Hooks/nested selection expansion)* |

### 2.11. Intruder / Automate (`app/src/intruder.rs`, `ws_transcript.rs`, `httpx.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Attack Modes (Classic 4 attacks, Turbo Rhai, WebSocket `ws_intruder`)** | ✅ Classic (Turbo/WS cần ext) | ✅ Automate | ✅ **3 chế độ mạnh vượt Burp mặc định** | Classic + Turbo Rhai (`timeout`/`max_ops`/`base_input` + `Log` viewer) + WebSocket (`WsTranscript`) |
| **Payload Positions `§` & `Auto §`** | ✅ Đủ | ✅ Đủ | ✅ HTTP + WS JSON (`httpx.rs:439-480`) | Vẫn thiếu `Auto §` cho XML, multipart, non-Cookie headers |
| **Payload Generators** | ✅ 18+ loại | ✅ Simple/File/Numbers/Null… | ✅ **9 loại (+`file:`, `date:`, `chars:`, `wordlist:`, `url:`, `xss:`)** | `intruder.rs:74-88, 330-576, 2045-2433`: Simple list, Numbers (+zero-pad width), Null, URL bypass, XSS cheat sheet, **Runtime file (`file.ls` + upload)**, **Dates**, **Brute forcer (`chars:`, cap 1M)**, **Bundled wordlist (`intruder.wordlists`)** |
| **Payload Processing Rules & Encoding** | ✅ Per-position + Decode + Skip | ✅ Preprocessors | ✅ **Per-set `set_process` + 9 rule (thêm `skip:REGEX`)** | `intruder.rs:156-203, 1231, 2434-2665`: hỗ trợ riêng từng Payload Set trên cả HTTP & WS; thiếu rule Decode (`url_decode`/`base64_decode`) & tùy chỉnh charset URL-encode |
| **Resource Pool, Concurrency, Grep-Match/Extract, Redirects & Retries** | ✅ Đủ | ✅ Đủ | ✅ **Đủ tất cả trong Intruder Settings (`:754, 1257-1332, 2783-2989`)** | Chọn **Resource Pool (`pool.ls`)**, Concurrency/RPS/Max-requests/Fingerprint, **Grep-Match**, **Grep-Extract** (`+ Location header`), **Redirections** (`max_hops 1..=10`), **Retries** (`0..=10`). *(Chọn pool read-only, chưa tạo/sửa pool ngay trong Intruder)* |
| **Results Workspace (Filter, Baseline Diff, Context Menu, Export, Tabs)** | ✅ Đủ | ✅ HTTPQL + Export | ✅ **Gỡ cap 5.000 → phân trang 200k + Filter + Baseline Diff + Export + Tab Rename/Dup/Close** | `intruder.rs:824-905, 1679-2043, 2668-2780, 3396-3624`: 12 cột (+Grep/Extract/Redirects, typed sort), Filter bar, Context menu, `Diff vs baseline`, Export CSV/JSON, Rename/Duplicate/Close tab (tự cancel job). Thiếu: multi-select kết quả, export chỉ dòng đã lọc, lưu bền tab Intruder qua restart *(còn bug `Duplicate` rớt field WS & `validate()` dùng `ix`, Mục 6.3)* |

### 2.12. Dashboard, Active/Passive Scanner & Findings / Issue Triage (`dashboard.rs`, `scan_launch.rs`, `issue_defs.rs`, `issue_forms.rs`, `shell.rs`)

> **Bước nhảy lớn nhất ở Lần 6:** Khoảng trống số 1 từ 5 lần audit trước (**Active Scan Launcher + Issue Triage + Report Export + Live Task Pause/Config**) nay đã **được lấp đầy gần như hoàn toàn**!

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Dashboard Tasks + Live Audit & Live Capture Pause/Config** | ✅ | ✅ Toggle Workflows | ✅ **Đã có Pause/Resume & cấu hình inline** | `dashboard.rs:124-155, 403-453, 768-871`: bật/tắt `scan.passive` & `proxy.capture`, chỉnh inline `scan.passive_scope` (`in`/`all`), `scan.strength`, `scan.threshold`. Vẫn thiếu: `New Live Task` modal, bấm mở dòng `Recent requests` (`:1108-1178`) |
| **Khởi chạy Active Vulnerability Scan từ UI (`job.start kind=scan`)** | ✅ `New scan` wizard | 🟡 Scanner plugin | ✅ **Mới ra mắt (`scan_launch.rs`, 523 LOC)** | Mở từ Dashboard `New scan…`, HTTP History, Site Map, hoặc `Scripts › Exec/Snippets`: chọn exchange IDs hoặc Host+limit, 52 built-in checks hoặc file/inline Rhai, strength/threshold/persona/browser (cảnh báo khi chọn DOM checks thiếu browser), RPS/Pool. **Vẫn thiếu:** `scan.points`/`scan.probe` interactive, tìm kiếm/chọn nhanh trên 52 checkbox, ghép built-in + custom cùng lúc |
| **Issue Definitions & Alert Filters** | ✅ | ✅ | ✅ Đủ `6/10 scan.*` | `issue_defs.rs:1-642` (+ghi chú yêu cầu browser cho 3 DOM checks) |
| **Audit Items table** | ✅ Dashboard › Audit items | — | ⛔ **Vẫn thiếu** | Job detail vẫn in JSON thô (`dashboard.rs:1180-1211`); scan job chưa có tab `Issues` riêng |
| **Issue Triage (`issue.set`) & Manual Issue (`issue.add`)** | ✅ Đủ | ✅ Findings | ✅ **Đủ CRUD & Triage (`issue.*` 5/5)** | `shell.rs:849-952, 1190-1240, 1341-1374` + `issue_forms.rs:103-278`: sửa State/Severity/Confidence/Note, lọc theo State, `⌘-click` multi-select bulk `Set state`, form `New issue…` (`issue.add`). *(Lưu ý: `issue.set` có lỗi `ro=true` trên `HEAD e2d9036`, đã vá ở unstaged WIP `shell.rs:861`.)* Thiếu `Shift-click` range & bulk Severity/Confidence |
| **Export Vulnerability Report (`issue.report`)** | ✅ HTML/XML Wizard | ✅ Export Findings | ✅ **5 định dạng (HTML, MD, SARIF, JSON, PDF)** | `issue_forms.rs:280-496`: lọc Host/Min severity/State/Scope/FP + chọn `Browser profile` khi xuất **PDF**. *(Lưu ý: `issue.report` có lỗi `ro=true` trên `HEAD e2d9036`, đã vá ở unstaged WIP `issue_forms.rs:379`.)* Thiếu chọn lẻ issue & template tùy chỉnh |

### 2.13. Core Utilities: Decoder, Comparer, Sequencer, Collaborator, Logger, Organizer

| Tool | Burp Suite Pro | Caido | Kage Desktop | Tiến triển mới & Khoảng trống còn lại (`path:line`) |
|---|---|---|---|---|
| **Decoder / Convert** | Cascading + Smart Decode + Hex edit | Convert Workflows | ✅ **`decoder.rs` (1.324 LOC): `codec.*` 6/6, 104 ops, `OpForm`, `unbake`, Hex edit, Saved Recipes, Send to** | Đã mở trọn **104 ops** (`codec.ops`, 7 submenu), form tham số có kiểu, **`codec.unbake`**, sửa Hex, lưu `_desktop/recipes.json`, Copy & Send to Repeater/Comparer. **Còn thiếu:** sửa panel trên vẫn cắt bỏ panel dưới (`:426`) thay vì cascade, ops chỉ có optional args bỏ qua `OpForm` (`:954`), `Step::Script` chưa lưu được vào recipe, binary handoff lossy UTF-8 (`:745, 759`) |
| **Comparer** | Side-by-side Words/Bytes + Sync Scroll + Diff nav | Diff via plugins | ✅ **`comparer.rs` (624 LOC): Side-by-Side Sync Scroll + Words/Lines/Bytes + Ignore WS/Case/Headers + Prev/Next** | Nâng cấp lên `DiffElement` (`DiffMode::Split` mặc định + toggle `Unified`), tô màu từng từ (`DiffInlineUnit::Word`), 3 tùy chọn Ignore, nút `Prev`/`Next`. **Còn thiếu:** chuyển mode ngay trong màn kết quả (phải bấm `Back`), nút `Swap`, `Hide unchanged`, đếm `Modified/Deleted/Added`, cột `Source` trên bảng chọn (`:208-215`) |
| **Sequencer** | Entropy Chart + Char/Bit + FIPS 140-2 + Live Control + Export | — | ✅ **`sequencer.rs` (1.188 LOC): Entropy & Bit `BarChart` + FIPS 140-2 + 5 locations + History + Pause/Analyze + Export** | Vẽ 2 biểu đồ `BarChart` (Char entropy + Bit count p-value), bảng FIPS 140-2 4 test, Numeric pattern, đủ 5 token locations (`Cookie`/`Form`/`Header`/`JSON pointer`/`Regex`), `From history`, Pause/Resume/Stop/Analyze-now, Export Tokens `.txt` & Analysis `.json`. **Bug nghiêm trọng:** `From history` gửi `rw = false` nên **luôn lỗi `read_only`** (`:533`), và Export `.txt` xuất nhầm job cũ khi đang ở tab Manual/History (`:385-401`)! Thiếu Sequencer settings (pad/base64), bit-transitions chart, Resource Pool |
| **Collaborator (OAST)** | Multi-tab, custom count, DNS/HTTP/SMTP tabs, auto-poll | QuickSSRF / OAST plugins | ✅ **`collaborator.rs` (868 LOC): `oast.*` 4/4 — Payloads pane (`oast.ls`), `oast.get`, Labels/Count, Request/Response tabs, Clear/Export** | Đủ 4/4 `oast.*` RPC, lọc theo `Client` (label) & probe, sinh 1..100 payload, bảng Hit có thời gian local & full raw (`oast.get`), Clear & Export JSON; đã sửa `oast_unseen` khi detach. **Còn thiếu:** `Auto-poll` ngay trong tab, tab riêng DNS/SMTP, cap `oast.ls` 200 (`:326`), `Clear` không xóa detail đang mở (`:781-795`) |
| **Logger** | All-origin + Capture + View Filter + Bambda + Export | Search (HTTPQL) | ✅ **`logger.rs` (894 LOC): `All history`, 11-tool filter, Presets, Capture filter, Clear/Show-all, CSV/JSON/HAR Export, `Audit log` (`audit.ls`)** | Đã nối `audit.ls` (1/1) + phân trang + lọc `fn`/Errors, 15 cột (+`Protocol`/`TLS`/`IP`/`Edited`/`Note`). **Còn thiếu:** Capture filter mới là view-only (không dừng lưu SQLite), `Audit log` thiếu lọc session/export/detail, `Clear` chưa áp khi bật `All history` (`:327-334`) |
| **Organizer** | Status + Notes + Edit req + Collections + Export | Replay Collections + Findings | ✅ **`organizer.rs` (1.014 LOC): `organizer.*` 8/8 — Colors, Tags, Rename Collection, Item Search, CSV/JSON Export** | Đủ 8/8 RPC (+`collection_set`), 9 màu, Tags, tìm item trong collection, xuất CSV/JSON. **Còn thiếu:** Req/Resp vẫn read-only (`:334, 339`), tìm kiếm chưa xuyên collection/body, context menu thiếu Comparer/Decoder/Sequencer/Authz/Scan, thiếu numeric `.sort_key` ở `#`/`Status`/`Length` (`:496-525`) |

### 2.14. Identity, Sessions, Browser Profiles, Environments & Hosted Files (`identity/*`, `browser.rs`, `scripts.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Personas & Login Macros / Recorded Logins** | ✅ Session handling + Macros | ✅ Auth plugins + Workflows | ✅ **Hoàn chỉnh 6/6 `persona.*` + 3/3 `browser.record_*` trên 6 tool** | `personas.rs`: **Edit-in-place**, **`refresh_on`**, HTTP Login Macros (`steps`/`extract`/`logged_in`/`logged_out`). `recorder.rs`: sửa/đổi thứ tự/xóa bước sau ghi. **Bug nghiêm trọng:** `recorder.rs:564` gọi `persona.show reveal:true` trên RO session làm **mất sạch headers/jar/indicators** khi lưu đè persona có sẵn, và form Profile/URL/Account vẫn mở khi đang ghi (`:625-658`)! |
| **Authorization Matrix (`Authz` + `authz_live`)** | 🟡 Extension Autorize | 🟡 Plugin Autorize | ✅ **Batch + Live Passive Auto-Replay (`authz_live`) + Matrix Inline Diff + Accounts + Pagination** | `identity/authz.rs` (1.161 LOC): toggle **`Live`** (`job.start kind=authz_live` + host/methods/q/static), chọn cả Vault `Accounts`, toggle **`Matrix`** (bấm cell vẽ inline `diff`), gỡ cap 5.000 dòng (`Load more`). **Vẫn thiếu:** Pause/Resume/Restart (chỉ có Cancel), cột URL/Method, lọc verdict, 1-click Diff ở list view, nút File as Issue; `row_detail` vẫn hiện `Status: 0` trên dòng lỗi (`:1044`) |
| **Vault / Accounts / Secrets / OTP / FUJIN / Passkeys (`passkey.*` 9/9)** | ⛔ Không có | ⛔ Không có | ✅ **Đủ `account.*` 12/12, `passkey.*` 9/9, `secret.*` 4/5, `vault.*` 5/6** | `accounts.rs`: **`account.otp_set`**, QR upload, **FUJIN `vault.import`**. `secrets.rs`: audited **`secret.get` Reveal/Copy**, **`vault.seal`/`unseal`**. `passkeys.rs` (847 LOC): đủ **9/9 `passkey.*`** kèm WebAuthn negative overrides *(COSE numeric `alg` đang được vá trong unstaged WIP)*. **Còn thiếu:** `otp.code` (0/1), `secret.forget_derived`, `vault.reveal` (đã phủ bởi `secret.get`+`account.reveal`), `.sort_key` thời gian trên `Secrets` & `Vault audit` (`secrets.rs:275-321`), auto-re-mask 15s & xóa `revealed` khi đổi project |
| **Disposable Mail (`mail.*` 4/4) & 2Captcha (`captcha.*` 4/4)** | ⛔ | ⛔ | ✅ **Đủ 4/4 `mail.*` & 4/4 `captcha.*`** | `identity/mail.rs`: thêm **`mail.wait`** (abortable 50s loop), **`Unmatched mail` (`all: true`)**, đã tách `check_task`/`wait_task` khỏi `action_task`. `identity/captcha.rs` (769 LOC): đủ **4/4 `captcha.*`** (Detect/Solve Token+Inject & Image/Report Refund/Usage+Balance + CTA mở Secrets khi thiếu key). Thiếu bảng lịch sử từng lần solve & passive auto-poll Mail |
| **Browser Profiles (ShardX + CDP — `browser.*` 19/21)** | 🟡 Burp Browser | ⛔ | ✅ **6 Profile Sections + `Engine…` Card (`19/21` RPC)** | `browser.rs` (1.912 LOC): Overview, **Cookies** (`cookies`/`set_cookies` + Reveal), **Storage** (`storage` + Reveal), **Console** (`eval`/`cdp`), **Screenshot** (`shot` + preview + Reveal in Finder), **WebAuthn** (`webauthn` fault-injection + linked `passkey.ls`), **`Engine…`** (`engine_check`/`engine_install`), gắn Vault account khi tạo profile. Chỉ còn 2 RPC script/scanner (`browser.profile`, `browser.trace`). *(Còn bug `clear_inspect()` để sót dữ liệu cũ khi chuyển profile, `:268-275`)* |
| **Environments (`{{env:}}`) & Hosted Files / Wordlists** | 🟡 Macro / Built-in | ✅ Native `Environments` & `Files` | ✅ **Đủ `5/5 environment.*` & `4/4 file.*` (trong `Scripts`)** | `scripts.rs:572-842, 1655-1868`: chọn active env (`{{env:NAME}}` / `{{env:ENV/NAME}}`), CRUD vars, upload/preview Hosted Files liên thông thẳng Intruder & Discover. Thiếu: quick env switcher trên titlebar/Repeater, sửa in-place Hosted File (hiện chỉ preview 200 dòng đầu `:721, 1858`), secret env vars |

### 2.15. Extensibility, Automation, Workflows & AI Integration (`scripts.rs`, `hooks.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| Plugin / Extension SDK & Marketplace | ✅ Montoya + BApp Store | ✅ JS/WASM + Store | 🔒 **Chủ đích hoãn (`DR-7`)** | Mở rộng qua Rhai sandbox + `--hook-rpc` (`DR-5`) + gRPC/CLI/MCP |
| **Scripting Workbench (`Scripts` tab + Hooks/Taps)** | ✅ Bambdas + BChecks | ✅ Workflows | ✅ **Top-level `Scripts` (6 sub-tabs: Exec, Jobs, Snippets, Envs, Files, Hooks)** | `scripts.rs` (1.940 LOC) + `hooks.rs` (1.263 LOC): streaming gRPC `Exec` + `Reference`, `job.start kind=script`, `snippet.*` (4/4) + chạy **Custom Scan Checks** inline, `hook.*` (5/5) + `tap.*` (3/3) + `local_rpc` pill. **Còn thiếu:** đọc kết quả spill `kage://out/<n>` (`out.read`), `Pause`/`Resume` trên Script Jobs (dù daemon hỗ trợ `call_gate`), Before/After Diff cho `hook.test`, bảng hit riêng cho Taps, nút `Open in Hooks` từ Snippets |
| AI Assistant / MCP Integration | ✅ Burp AI | ✅ Shift AI | 🔒 **External-agent-first qua CLI & MCP (`DR-8`)** | Chủ đích không nhúng AI copilot trong app (`DR-8`); `kage mcp` lên **105 core / 236 all tools** + elicitation `--approve`; Desktop vẫn chưa có MCP Approval Queue UI (`docs/design/09`) |

### 2.16. Settings, Networking, TLS/mTLS, CA & Appearance (`settings.rs`, `kage_settings.rs`, `net_settings.rs`, `project_settings.rs`, `theme.rs`)

| Tính năng | Burp Suite Pro | Caido | Kage Desktop | Chi tiết & Bằng chứng |
|---|---|---|---|---|
| **Multi-Listener Manager (`listen.*` 3/3)** | ✅ Nhiều listener | ✅ Multiple listeners | ✅ **Runtime Listeners không cần restart (`Settings › Proxy listener`, 7 loại)** | `net_settings.rs:14-22, 172-280, 434-629`: liệt kê/thêm/xóa live **`reverse`, `tcp_reverse`, `quic_reverse`, `transparent`, `transparent_udp`, `dns`, `socks5`** (`public`/`persist`, copyable `pf` hint, auto-reload qua `listener-started`/`stopped`, `DR-18`). Thiếu `wireguard` trong dropdown; primary `proxy.listen` vẫn cần restart |
| **CA Certificate Export & One-Click OS Keychain Trust** | ✅ Export + Import | ✅ Download CA | ❌ **Vẫn 0% UI (CLI `kage ca` có)** | Chỉ có `net.ca_certs` (upstream extra CAs); chưa có nút Export Kage CA / `Trust in Keychain` / xem trạng thái CA |
| **Client Certificates (mTLS) & PKCS#11 (`net.cert_*`)** | ✅ Add/Edit/Remove | ✅ Upstream TLS/Auth | ✅ **Đủ CRUD PEM / PKCS#12 / PKCS#11 (`Settings › Connections & TLS`)** | `net_settings.rs:282-412, 632-824` (`net.show`, `net.cert_add`, `net.cert_rm`): tôn trọng `--pkcs11-module` allowlist (`DR-6`) & bắt buộc `{{secret:NAME}}` cho PIN. *(Ô mật khẩu PKCS#12 chưa mask `:146`; file picker chặn file ngoài project thay vì stage `:68-76`)* |
| **Upstream Routes, DNS Overrides, Pass-Through, Invisible, Resource Pools** | ✅ Bảng cấu trúc | ✅ Bảng cấu trúc | 🟡 **Gõ raw text qua `config.set` (`kage_settings.rs`)** | Đã thêm `net.upstream`, `net.dns_overrides`, `net.dns_strip_ech` (`kage_settings.rs:294, 315, 918-950`); 8 RPC `net.*` & 2 RPC `pool.*` (`set`/`rm`) vẫn sửa dạng text theo dòng thay vì bảng CRUD |
| **Theme, Font, Density & Layout/Startup** | ✅ Dark/Light + Scale | ✅ Dark/Light | ✅ Tốt (còn 3 điểm cũ) | Vẫn thiếu `Follow System`, chọn font bằng picker, `Typeset` vẫn không scale theo `ui_size` (`theme.rs:46-78`), và `Layout & startup` vẫn trống cài đặt startup (`settings.rs:513-533`) |

---

## 3. Danh mục "Backend đã sẵn sàng nhưng UI chưa nối trực tiếp" (34 / 230 Daemon RPCs)

> Tổng cộng `crates/kage-daemon/src/fns/` đăng ký **230 RPC trên 44 namespace** (+26 RPC, +4 namespace từ lần 5: `browser.trace`, `codec.ops`, `environment.{ls,rm,set,unset,use}`, `file.{get,ls,put,rm}`, `http.{profiles,send_group}`, `import.{burp,mitm}`, `intruder.wordlists`, `listen.{add,ls,rm}`, `oast.get`, `organizer.collection_set`, `pack.backup`, `snippet.{get,ls,rm,save}`; 224 đăng ký chuỗi trực tiếp + 6 qua 3 helper: `codec.{bake,unbake}`, `scan.{enable,disable}`, `import.{burp,mitm}`).
>
> Hiện `app/src/` (production code trên `HEAD e2d9036`, loại trừ `#[cfg(test)]` và config key `"net.invisible"` tại `kage_settings.rs:902`) gọi trực tiếp **196 RPC (85,2%)** (ngoài ra còn gọi trực tiếp gRPC `Exec` streaming, `Status`, `OpenSession`/`CloseSession`, `Watch`, `ReadBlob`). Chỉ còn **34 RPC (14,8%)** chưa gọi trực tiếp — trong đó **10 RPC** chỉnh được gián tiếp qua `config.set` và **17 RPC** là primitive cho CLI/Rhai/async thay thế!

### 3.1. Bảng tổng quan độ phủ 44 Namespaces

| Mức độ | Số NS | Danh sách Namespaces (Wired / Total RPC) |
|---|---:|---|
| **FULLY WIRED (100%)** | **29** | **`account` (12/12)**, **`audit` (1/1)**, **`captcha` (4/4)**, **`codec` (6/6)**, `compare` (1/1), `config` (3/3), `diff` (1/1), **`environment` (5/5)**, `export` (2/2), **`file` (4/4)**, **`graphql` (4/4)**, `grpc` (4/4), `hook` (5/5), **`import` (4/4)**, **`intruder` (3/3)**, **`issue` (5/5)**, **`listen` (3/3)**, **`mail` (4/4)**, **`oast` (4/4)**, **`organizer` (8/8)**, **`pack` (4/4)**, **`passkey` (9/9)**, `persona` (6/6), `rewrite` (6/6), **`scope` (6/6)**, `seq` (1/1), **`snippet` (4/4)**, `tap` (3/3), `ws` (6/6) |
| **PARTIALLY WIRED** | **10** | **`browser` (19/21)**, **`history` (10/12)**, **`http` (3/4)**, `icpt` (9/11), `job` (8/9 — `job.start` đạt **8/8 kinds**), **`net` (3/13)** *(+8 chỉnh qua `config.set`)*, **`pool` (1/3)** *(+2 chỉnh qua `config.set`)*, `scan` (6/10), **`secret` (4/5)**, **`vault` (5/6)** |
| **UNEXPOSED (0%)** | **5** | `authz` (0/1 — *dùng async `job.start kind=authz` & `authz_live`*), `daemon` (0/1 — *dùng gRPC `Status`*), `otp` (0/1), `out` (0/1), `session` (0/4 — *dùng gRPC `OpenSession`/`CloseSession`*) |

### 3.2. Phân loại toàn bộ 34 RPC chưa gọi trực tiếp trên Desktop UI

1. **Nên nối trực tiếp để nâng trải nghiệm UI (15 RPC)**:
   - **`net.*` CRUD cấu trúc (8 RPC — hiện chỉnh raw text qua `config.set`):** `net.ca_add`, `net.ca_rm`, `net.route_add`, `net.route_rm`, `net.pass_add`, `net.pass_rm`, `net.verify`, `net.invisible`.
   - **`pool.*` CRUD trực tiếp (2 RPC — hiện chỉnh raw text qua `config.set`):** `pool.set`, `pool.rm` (để thêm/sửa Resource Pool ngay trong Intruder/Scanner hoặc bảng Settings).
   - **`out.read` (1 RPC):** Cho phép bấm đọc kết quả bị spill (`kage://out/<n>`, >16 KiB) ngay trong `Scripts › Exec`.
   - **`icpt.show`, `icpt.sources` (2 RPC):** Đồng bộ trạng thái Intercept và danh sách nguồn trực tiếp từ daemon thay vì suy diễn cục bộ.
   - **`secret.forget_derived`, `otp.code` (2 RPC):** Xóa cache derived-secret masking trong Vault & công cụ tính OTP ad-hoc trong Decoder/Identity.
2. **Đã có đường thay thế tương đương hoặc dùng gián tiếp trên UI (7 RPC)**:
   - `authz.matrix` (UI dùng async `job.start kind=authz` & `authz_live`), `http.ws` (UI dùng persistent `ws.open`), `vault.reveal` (UI dùng `account.reveal` & `secret.get reveal:true`), `scan.url_bypass` & `scan.xss_cheatsheet` (UI dùng gián tiếp qua Intruder generators `url:`/`xss:`; có thể mở thêm trình duyệt cheat-sheet), `history.body` & `history.request` (UI đọc đủ qua `history.message` + gRPC `ReadBlob`).
3. **Bản chất là primitive cho Script / Scanner / CLI / OS nội bộ — không nhất thiết phải nối nút UI (12 RPC)**:
   - `scan.points`, `scan.probe`, `browser.trace`, `browser.profile` (API để Rhai active checks & scripts gọi bên trong `kage exec`/scan).
   - `job.wait` (CLI blocking poll; Desktop dùng push event stream).
   - `daemon.status`, `session.{ls,info,set,emit}` (Desktop quản lý session riêng qua gRPC `Status`/`OpenSession`/`CloseSession`; chỉ hữu ích nếu mở rộng bảng Sessions Inspector).
   - `net.local_open`, `net.local_close` (Linux-only internal cho `kage run` netns).

---

## 4. Bộ Hợp đồng CLI, MCP & Daemon Đầy Đủ (Complete CLI & MCP Contracts Audit)

> **Phạm vi:** Toàn bộ `crates/kage/src/` (**18 file · 6.866 LOC**), `crates/kage-daemon/src/cli.rs` (**234 LOC**) & `fns/` (**41 file · 28.845 LOC · 230 RPC / 44 namespaces**), `crates/kage-query/` (**1.421 LOC**), `crates/kage-rpc/src/error.rs`, `crates/kage-view/src/handle.rs`, `skills/kage/SKILL.md` và `README.md`.

### 4.1. Global Flags, Environment Variables, Transport & Security Boundaries

#### A. 8 Global Flags của `kage` (`crates/kage/src/main.rs:36-72`)

| Flag | Env var mặc định | Hành vi & Hợp đồng | Trailing sau External verb? (`domain.rs:586-655`) |
|---|---|---|---|
| `--data PATH` | `KAGE_DATA` | Thư mục project (`--data` → `KAGE_DATA` → tìm ngược `kage-data/{_kaged,_index}` tối đa tới `$HOME` → tạo `./kage-data` mode `0700`, `client.rs:26-60`). Bỏ qua khi dùng `--remote`. | ✅ Có (nhường nếu RPC khai báo `data`) |
| `--session KEY` | `KAGE_SESSION` → `PI_SESSION_ID` | Khóa session: `--session` → `KAGE_SESSION` → `omp:$PI_SESSION_ID` → `tty:<ppid>` (`client.rs:63-77`). | ✅ Có (nhường nếu RPC khai báo `session`: `audit.ls`) |
| `--json` | *(non-TTY mặc định)* | Ép xuất JSON 1 dòng / NDJSON (`output.rs:18-26`). Xung đột với `--text`. | ✅ Có |
| `--text` | *(TTY mặc định)* | Ép xuất bảng / JSON pretty (`output.rs:18-26`). | ✅ Có (nhường nếu RPC khai báo `text`) |
| `--project LINK` | — | Đọc project đã liên kết (`<data>/links.toml`) qua `kaged` riêng ở **read-only session (`#ro`)** (`main.rs:315-322, 361-381`). Cấm ghép với trailing `--data` (`:497-510`). | ✅ **Đã hỗ trợ** (`domain.rs:635`, `main.rs:363-381`) |
| `--idempotency-key KEY` | `KAGE_IDEMPOTENCY_KEY` | Retry-safe 24h cho lời gọi `Sends`/`Mutates` có cùng key + args (`main.rs:53-56, 193-200`). | ✅ Có |
| `--remote HOST:PORT` | `KAGE_REMOTE` | Kết nối `kaged --control-tcp` qua gRPC TCP + `Authorization: Bearer <token>` (không tự spawn/restart, `client.rs:110-195`). | ✅ **Đã hỗ trợ** (`domain.rs:633`, `main.rs:346-360`) |
| `--token-file PATH` | `KAGE_REMOTE_TOKEN_FILE` / `KAGE_REMOTE_TOKEN` | File chứa control token (`<data>/_kaged/control.token`, `0600`) cho `--remote`. | 🟡 **Chỉ chạy khi `--remote` cũng đặt trailing** *(bug nếu `--remote` leading + `--token-file` trailing, `main.rs:312` — Mục 4.7 #2)* |

- **Các biến môi trường khác:** `KAGED`, `KAGED_LOG`, `KAGE_MCP_TOOLS`, `KAGE_MCP_APPROVE`, `INTERACTSH_SERVER`, `INTERACTSH_TOKEN`, `SSL_CERT_FILE`, `HOME`.

#### B. Transport, Confinement & Read-Only / Local-Only Boundaries

- **Local UDS (`client.rs:147-158, 239-285`):** Mặc định qua Unix Domain Socket (`<data>/_kaged/kaged.sock`), tự spawn managed `kaged` (idle exit 15m, lease TTL 2h), giới hạn message gRPC **64 MiB**.
- **Remote TCP (`--remote`, `main.rs:225-257`):** Từ chối (exit 2 `usage`) **12 thao tác `local_only`**: `--project`, `proxy`, `run`/`__netns-run`, `ca`, `fp`, `link`, `env`, `daemon ls`, `daemon stop`, `show --raw --local`, `account share`, và **`oast listen`** (đã bổ sung!).
- **Linked Project Read-Only (`--project`, `main.rs:416-437`, `fns/mod.rs:51-128`):** Chỉ cho phép reads (`ls`, `show`, `search`, `map`, `call`, `exec`, `watch`, `ref`, `mcp`, `session info|ls`, `scope show|check|audit`, `daemon status`, external reads trừ `local_verb`). Phía daemon `call_guard()` kiểm tra `desc.effect_of(args)` (tôn trọng `.escalates()` và `.dynamic_effect()`), từ chối mọi `Effect != Reads` **và** mọi `is_reveal()` (**12 RPC trong `REVEALS`**: `account.{reveal,totp,hotp}`, `vault.reveal`, `passkey.export`, `pack.{export,backup}`, `export.{har,snippet}`, `secret.forget_derived`, **`browser.{eval,cdp}`**; cộng cờ `reveal`/`include_secrets` và `seq.analyze` đọc traffic).
- **Hợp đồng `kaged` CLI (`crates/kage-daemon/src/cli.rs:18-130`):**
  - Core: `--data DIR`, `--managed`, `--idle-exit 15m`, `--lease-ttl 2h`, `--control-tcp 127.0.0.1:PORT` (**bắt buộc loopback**, `control.rs:68-70`, `DR-12`), `--control-origin ORIGIN`, `--hook-rpc unix:///ABS.sock` + `--hook-rpc-timeout 2s` (`DR-5`), `--pkcs11-module PATH` (`DR-6`).
  - Listeners: `--listen`, `--upstream`, `--socks5` (`--socks5-udp`), `--transparent` (Linux/macOS), `--transparent-udp` (Linux), **`--upstream-h3 off|alt-svc|force`** (`daemon.rs` `UpstreamH3Opt`), `--quic-reverse`, `--reverse`, `--tcp-reverse`, `--tun` (Linux/macOS), `--dns`, `--wireguard` (`--wireguard-endpoint`). Ngoài ra **runtime listeners** quản lý động qua `listen.{add,ls,rm}` (`DR-18`).

---

### 4.2. Hợp đồng Top-Level Clap Subcommands & Built-in Verbs (`main.rs:74-169`, `verbs.rs`)

| Lệnh Top-level | Subcommands / Flags chính | Cần `kaged`? | `--remote` | `--project` (RO) | Ánh xạ gRPC / RPC & Ghi chú |
|---|---|---:|---:|---:|---|
| `kage session` | `open [--parent --name --scope --ro -q]`, `ls` *(cột `NAME`/`EXPIRES`)*, `info`, `close [H]`, `set K=V`, `emit KIND TEXT` | ✅ | ✅ | `info`, `ls` | `open`/`close` qua gRPC; 4 lệnh còn lại qua `session.{ls,info,set,emit}` |
| `kage exec` | `-e CODE \| FILE \| -` `[--timeout 30..120 --max-ops 1M..50M --reset]` | ✅ | ✅ | ✅ (reads) | gRPC streaming `Exec`; Rhai stateful theo session; kết quả >16 KiB spill sang `kage://out/<n>` |
| `kage call` | `<FUNC> [JSON_ARGS]` | ✅ | ✅ | ✅ (reads) | Gọi thẳng bất kỳ **1/230 RPC** bằng tên chấm; `{pending:true}` → exit 5 |
| `kage ref` | `[QUERY…] [--limit 20] [--dump] [--defs DIR] [--schema]` | ❌ Local | ✅ | ✅ | Đọc trực tiếp từ registry biên dịch sẵn |
| `kage watch` | `[--types a,b] [--lines] [--scope in\|all] [--since N] [--exchanges]` | ✅ | ✅ (backoff 0.5–5s) | ✅ | Stream `KAGE-READY` + `KAGE-EVENT <kind> … seq=N` hoặc NDJSON |
| `kage env` | `[--shell sh\|fish]` | ✅ | ❌ Local | ❌ | Xuất `KAGE_DATA`, `KAGE_SESSION`, `HTTP(S)_PROXY` (gắn session tag), CA env vars |
| `kage mcp` | `[--tools core\|all\|none\|ns,…] [--approve auto\|none\|sends\|mutates] [--no-events]` | ✅ (on-demand) | ✅ | ✅ (RO) | MCP Server qua stdio; `--tools` nay validate tên namespace (`mcp/tools.rs:145-166`) |
| `kage link` | `add PATH --as NAME`, `ls`, `rm NAME` | ❌ Local | ❌ Local | ❌ | Quản lý `<data>/links.toml` (`0600`) |
| `kage skill` | `install [--target omp\|claude\|agents --dir DIR]`, `show` | ❌ Local | ✅ | ❌ | Cài `SKILL.md`, `references/api.md`, `references/examples/*.rhai` |
| `kage ls` | `--host --method --status --path --origin --tag --since --until --regex --in --query --limit --cursor --scope --body --exclude-probes --reveal --hl --note --q` + **`--q-opts`** + **`--no-count`** | ✅ | ✅ | ✅ | Wrapper đầy đủ `history.ls` (`verbs.rs:144-209, 504-514`) |
| `kage show` | `<ID\|HANDLE> [--part --grep -C --range --max --headers --reveal --encoded --plain --proto --message --raw --local -o]` | ✅ | ✅ *(trừ `--raw --local`; `--proto` gửi nguyên path)* | ✅ | Hỗ trợ `kage://@proj/ex/…`, `kage://out/…` (`out.read`), `history.show`, `--raw` `ReadBlob` (`verbs.rs:845-853`) |
| `kage search` | `[TEXT] [--in --regex --since --until --limit --cursor --scope --reveal]` | ✅ | ✅ | ✅ | Wrapper `history.search` |
| `kage map` | `[--host --prefix --scope]` | ✅ | ✅ | ✅ | Wrapper `history.map` |
| `kage scope` | `show`, `add RULE [--exclude]`, `rm RULE [--exclude]`, `check URL`, `enforce on\|off`, `audit [--limit 20]` | ✅ | ✅ | `show`, `check`, `audit` | Wrapper đủ 6/6 `scope.*` RPC |
| `kage daemon` | `status`, `stop [--force]`, `ls` | `status`/`stop` | `status` | `status` | `ls` đọc user index local; `stop` bảo vệ session khác trừ `--force` |
| `kage proxy` | `[KAGED_FLAGS…]` | `exec kaged` | ❌ Local | ❌ | Foreground user-run `kaged --data <dir> …` |
| `kage ca` | `[status \| trust [--keychain] \| untrust [--keychain]]` | ❌ Local | ❌ Local | ❌ | Per-user CA & OS trust store (Linux NSS; macOS Keychain cần `--keychain`) |
| `kage fp` | `serve [--listen --out]`, `send --profile P [--http 1.1\|2\|3 --insecure] URL`, `profiles` | ❌ Local | ❌ Local | ❌ | Feature `browser-fingerprint` |
| `kage plan` | `run FILE.yaml`, `check FILE.yaml` | `run` ✅ / `check` ❌ | ✅ *(giữ nguyên path)* | ❌ | CI plan YAML: `scope`, `personas`, `import` (**`spec\|har\|burp\|mitm`** + pass-through options), `jobs` (lấy động từ `job.start`), `report` (**`sarif\|json\|md\|html\|pdf`** + pass-through), `fail_on`, `timeout` (`plan.rs:124-247`) |
| `kage run` | `[--tag T] -- CMD…` *(+ hidden `__netns-run`)* | ✅ | ❌ Local | ❌ | Linux-only (`unshare` user+net+mnt ns + TUN `kage0`) |
| *(Special external)* | **`kage send [ID] [OPTS]`**, **`kage diff A B`**, **`kage oast listen [OPTS]`**, **`kage account share NAME --to LINK`** | `oast listen` ❌; còn lại ✅ | `send`, `diff` ✅; `share`/`oast listen` ❌ | `diff` ✅; `share`/`oast listen` ❌ | Top-level shortcuts (`domain.rs`, `main.rs:248-257, 325-332`) |

---

### 4.3. Hợp đồng Registry-Driven Dispatch (`Cmd::External`) & Danh mục Đầy đủ 44 Namespaces (230 RPCs)

#### A. Quy tắc Dispatch, Alias & Coercion (`crates/kage/src/domain.rs`)
- **Dispatch động:** `kage <group> <sub> [ARGS] [--opt V]` ánh xạ sang `<group>.<sub>` từ `kage_daemon::functions()`, khớp dài nhất tối đa **3 từ**, tự đổi `_` ↔ `-`, hỗ trợ `--flag=val`, `--no-<bool>`, bool words `true|false|1|0|yes|no|on|off` (`:178-183`), lặp cờ `array` để nối mảng, `after_help(&builtins)` tự ẩn các built-in Clap (`daemon`, `scope`, `session`, `main.rs:179-186`) và liệt kê đúng **42** mục (`send`, `diff` + 40 nhóm).
- **6 Alias chính thức (`domain.rs:17-24`):** `account show` → `account.get`, `secret show` → `secret.get`, `authz run` → `authz.matrix`, `captcha balance` → `captcha.usage`, `ws replay` → `http.ws`, `ws connect` → `ws.open`.
- **Quy tắc đọc & ép kiểu (`domain.rs:141-310`):** `@FILE` / `@-` (text), `@b64:FILE` / `@b64:-` (base64 cho `string`), `path` (giữ nguyên chuỗi khi `--remote`, tuyệt đối hóa khi local), `file_or_text` (đọc nội dung gửi lên khi `--remote`), `array` (parse `[...]`, tách dòng `@FILE`, giữ nguyên 1 phần tử cho `--set-header`/`--headers` & `sets` khớp `is_set_spec`, tách `,` cho `is_word_list()`, wrap object thành `[{...}]`), và **`map` nhận cả JSON `{...}` lẫn `k=v,k=v`** (`domain.rs:283-299`).

#### B. Bảng tra cứu đầy đủ 44 Namespaces / 230 RPCs (`HEAD e2d9036`)

> Phân bổ `Effect` cơ sở: **91 `Reads` · 111 `Mutates` · 28 `Sends`** (= 230).
> **16 RPC có `.takes_secrets()`** (mở rộng `{{secret:}}`/`{{acct:}}`/`{{mail:}}`/`{{oast}}`/`{{env:}}` lúc gửi): `graphql.{fingerprint,introspect,query,recover}`, `grpc.{call,describe,ls}`, `http.{send,send_group,ws}`, `icpt.fwd`, `persona.{login,refresh}`, `scan.probe`, `ws.{open,send}`.
> **17 RPC có `.escalates()`** (15 `reveal`→`Mutates`, `captcha.usage` `balance`→`Sends`, `listen.add` `public`→`Sends`) và **6 RPC có `.dynamic_effect()`** (`issue.report`, `mail.{ls,wait}`, `oast.poll`, `seq.analyze`, `session.set`).

| # | Namespace (CLI Group) | Tổng RPC | MCP `core` | Effect (`R/M/S`) | Toàn bộ Verbs (`kage <group> <verb>`) | Desktop UI |
|---:|---|---:|:---:|:---:|---|---:|
| 1 | `account` | 12 | — | `2/10/0` | `get` *(alias `show`)*, `hotp`, `ls`, `new`, `otp add`, `otp set`, `recovery add`, `recovery next`, `reveal`, `rm`, `set`, `totp` *(+ local `share`)* | **12/12** |
| 2 | `audit` | 1 | ✅ | `1/0/0` | `ls` | **1/1** |
| 3 | `authz` | 1 | — | `0/0/1` | `matrix` *(alias `run`)* | 0/1 *(job)* |
| 4 | `browser` | 21 | — | `7/9/5` | `cdp`, `cookies`, `engine check`, `engine install`, `eval`, `ls`, `new`, `open`, `profile`, `record show`, `record start`, `record stop`, `rm`, `set cookies`, `shot`, `start`, `stop`, `storage`, `templates`, **`trace`**, `webauthn` | **19/21** |
| 5 | `captcha` | 4 | — | `2/0/2` | `detect`, `report`, `solve`, `usage` *(alias `balance`)* | **4/4** |
| 6 | `codec` | 6 | ✅ | `6/0/0` | `bake`, `decode`, **`ops`**, `script`, `script examples`, `unbake` | **6/6** |
| 7 | `compare` | 1 | — | `1/0/0` | `text` | **1/1** |
| 8 | `config` | 3 | — | `1/2/0` | `set`, `show`, `unset` | **3/3** |
| 9 | `daemon` | 1 | — | `1/0/0` | `status` *(Clap `daemon` thêm `stop`, `ls`)* | 0/1 *(gRPC)* |
| 10 | `diff` *(bare)* | 1 | ✅ | `1/0/0` | `kage diff A B` | **1/1** |
| 11 | **`environment`** | **5** | — | `1/4/0` | **`ls`, `rm`, `set`, `unset`, `use`** | **5/5** |
| 12 | `export` | 2 | ✅ | `0/2/0` | `har`, `snippet` | **2/2** |
| 13 | **`file`** | **4** | — | `2/2/0` | **`get`, `ls`, `put`, `rm`** | **4/4** |
| 14 | `graphql` | 4 | — | `0/0/4` | `fingerprint`, `introspect`, `query`, `recover` | **4/4** |
| 15 | `grpc` | 4 | — | `1/0/3` | `call`, `decode`, `describe`, `ls` | **4/4** |
| 16 | `history` | 12 | ✅ | `10/2/0` | `annotate`, `body`, `get`, `ls`, `map`, `match`, `message`, `query`, `request`, `rm` *(+`--ids`)*, `search`, `show` | **10/12** |
| 17 | `hook` | 5 | **✅** | `2/3/0` | `add`, `ls`, `rm`, `set`, `test` | **5/5** |
| 18 | `http` | 4 | ✅ | `1/0/3` | **`profiles`**, `send` *(shortcut `kage send`)*, **`send group`**, `ws` *(alias `ws replay`)* | **3/4** |
| 19 | `icpt` | 11 | ✅ | `4/5/2` | `annotate`, `drop`, `drop all`, `fwd`, `fwd all`, `get`, `ls`, `off`, `on`, `show`, `sources` | 9/11 |
| 20 | `import` | 4 | ✅ | `0/4/0` | **`burp`**, `har`, **`mitm`**, `spec` | **4/4** |
| 21 | `intruder` | 3 | — | `3/0/0` | `check`, `examples`, **`wordlists`** | **3/3** |
| 22 | `issue` | 5 | ✅ | `2/3/0` | `add`, `ls`, `report` *(dyn R/M, +`pdf`)*, `set`, `show` | **5/5** |
| 23 | `job` | 9 | ✅ | `4/2/3` | `cancel`, `ls`, `pause`, `restart`, `resume`, `rows`, `show`, `start` *(**8 kinds**)*, `wait` | 8/9 |
| 24 | **`listen`** | **3** | — | `1/2/0` | **`add`** *(esc `public`→S)*, **`ls`**, **`rm`** | **3/3** |
| 25 | `mail` | 4 | — | `2/2/0` | `ls`, `new`, `read`, `wait` | **4/4** |
| 26 | `net` | 13 | — | `1/12/0` | `ca add`, `ca rm`, `cert add`, `cert rm`, `invisible`, `local close`, `local open`, `pass add`, `pass rm`, `route add`, `route rm`, `show`, `verify` | 3/13 *(+8 cfg)* |
| 27 | `oast` | 4 | ✅ | `2/2/0` | **`get`**, `ls`, `new`, `poll` *(+ standalone `oast listen`)* | **4/4** |
| 28 | `organizer` | 8 | — | `2/6/0` | `add`, `collection add`, `collection rm`, **`collection set`**, `collections`, `ls`, `rm`, `set` | **8/8** |
| 29 | `otp` | 1 | — | `1/0/0` | `code` | 0/1 |
| 30 | `out` | 1 | **✅** | `1/0/0` | `read` | 0/1 |
| 31 | `pack` | 4 | — | `1/3/0` | **`backup`**, `export`, `import`, `show` | **4/4** |
| 32 | `passkey` | 9 | — | `1/8/0` | `export`, `forge`, `import`, `ls`, `new`, `register`, `rm`, `set`, `sign` | **9/9** |
| 33 | `persona` | 6 | **✅** | `2/2/2` | `login`, `ls`, `refresh`, `rm`, `set`, `show` | **6/6** |
| 34 | `pool` | 3 | — | `1/2/0` | `ls`, `rm`, `set` | 1/3 *(+2 cfg)* |
| 35 | `rewrite` | 6 | **✅** | `3/3/0` | `add`, `ls`, `rm`, `set`, `test` *(Reads + esc `reveal`)*, `trace` | **6/6** |
| 36 | `scan` | 10 | ✅ | `5/4/1` | `disable`, `enable`, `filter add`, `filter ls`, `filter rm`, `points`, `probe`, `rules`, `url bypass`, `xss cheatsheet` | 6/10 |
| 37 | `scope` | 6 | ✅ | `3/3/0` | `add`, `audit`, `check`, `enforce`, `rm`, `show` | **6/6** |
| 38 | `secret` | 5 | — | `2/3/0` | `forget derived`, `get` *(alias `show`)*, `ls`, `rm`, `set` | 4/5 |
| 39 | `seq` | 1 | — | `1/0/0` | `analyze` *(dyn R/M)* | **1/1** |
| 40 | `session` | 4 | — | `2/2/0` | `emit`, `info`, `ls`, `set` *(Clap `session` thêm `open`, `close`)* | 0/4 *(gRPC)* |
| 41 | **`snippet`** | **4** | — | `2/2/0` | **`get`, `ls`, `rm`, `save`** | **4/4** |
| 42 | `tap` | 3 | — | `1/2/0` | `add`, `ls`, `rm` | **3/3** |
| 43 | `vault` | 6 | — | `2/4/0` | `audit`, `import`, `reveal`, `seal`, `status`, `unseal` | 5/6 |
| 44 | `ws` | 6 | ✅ | `3/1/2` | `close`, `ls`, `message`, `messages`, `open` *(alias `connect`)*, `send` *(+ alias `replay`→`http.ws`)* | **6/6** |

---

### 4.4. Hợp đồng Output, Exit Codes, Handles, `kage-query`, `watch` & `plan`

- **Output & Untrusted Data Contract (`crates/kage/src/output.rs:18-158`):** Giữ nguyên hợp đồng TTY bảng / Non-TTY NDJSON (`{"meta":…}` cuối), hàng rào `<<<kage:untrusted …>>>` trên `kage show`, mask vault `‹password len=N sha256:…›`, lỗi 1 dòng trên `stderr` + `{"error":…}` trên `stdout` khi JSON.
- **10 Exit Codes cố định (`crates/kage-rpc/src/error.rs:10-28, 59-70`):** `0 OK`, `1 RUNTIME`, `2 USAGE` (`InvalidArgument`), `3 NOT_FOUND` (`NotFound`), `4 DAEMON` (`FailedPrecondition`), `5 PENDING` (`DeadlineExceeded`, không phải lỗi), `6 SCRIPT` (`Aborted`), `7 BUDGET` (`ResourceExhausted`), `8 CANCELLED` (`Cancelled`), `9 SEALED` (`PermissionDenied`). Đã đồng bộ ánh xạ gRPC status ↔ exit code hai chiều (`c11e8c9`, `d0041e6`).
- **10 `kage://` Handle Kinds (`crates/kage-view/src/handle.rs`):** `ex`, `ic`, `job`, `oast`, `mail`, `acct`, `iss`, `profile`, `s`, `out` + dạng liên kết read-only `kage://@<link>/<kind>/<id>`.
- **Shared Query Language (`crates/kage-query/src/lib.rs`, 30 keys):**
  - Toán tử: `AND` / khoảng trắng, `OR`, `NOT` / `-term`, `( )`, `,` OR giá trị, `"..."`.
  - **21 metadata keys (+3 mới):** `host:`, `method:`, `status:`, `ext:`, `mime:`, `class:`, `tag:`, `tool:`/`origin:`, `path:`, `url:`, `query:`, `len:`, `id:`, `parent:`, `hl:`, `note:`, `params:`, `edited:`, **`proto:`/`protocol:`**, **`ip:`**, **`tls:`**.
  - **9 deep keys (hỗ trợ `/regex/`):** `req:`, `resp:`, `body:`, `header:`, `reqbody:`, `respbody:`, `reqheader:`, `respheader:`, `any:`.
- **Event Stream (`kage watch`, `crates/kage-daemon/src/events.rs`):** Phát **29 loại event đặt tên** (+6 mới: **`backup`**, **`environment`**, **`issue-set`**, **`listener-started`**, **`listener-stopped`**, **`organizer`**, cùng 23 loại cũ: `browser`, `browser-record`, `captcha`, `daemon-exit`, `held`, `history-annotate`, `history-rm`, `issue`, `job-done`, `job-paused`, `job-progress`, `job-resumed`, `mail`, `net-warning`, `oast`, `passkey`, `pool-backoff`, `scope-edit`, `scope-hidden`, `scope-out`, `session`, `tap`, `vault-reveal`) + 2 loại luồng traffic (`exchanges`, `batch`).
- **CI Plan Contract (`kage plan run|check FILE.yaml`, `crates/kage/src/plan.rs`):** Chạy `scope` → `personas` → `import` (**`spec`/`har`/`burp`/`mitm`** với pass-through options) → `jobs` (lấy động từ enum `job.start`, *xem lỗi `authz_live` ở Mục 4.7*) → `report` (**`sarif`/`json`/`md`/`html`/`pdf`** với pass-through options) → kiểm tra `issue.ls` (`state: "open"`, `scope: "in"`, `severity >= fail_on`). Tôn trọng `--remote` khi resolve `path` (`plan.rs:124-128`).

---

### 4.5. Hợp đồng MCP Server (`kage mcp`, `crates/kage/src/mcp/`)

| Thành phần MCP | Chi tiết hợp đồng đã kiểm chứng (`path:line`) |
|---|---|
| **Protocol & Transport** | Stdio (`rmcp`), hỗ trợ **MCP `2026-07-28`** (`server/discover`, per-request `_meta`, `input_required`, `subscriptions/listen`, Tasks) và các bản **2025** qua `initialize`; session mặc định `mcp:<pid>`; cache TTL 1h (`mcp/mod.rs:1-46`). |
| **Tools (`--tools`)** | **6 Generic Tools** (`session_open`, `session_list`, `session_close`, `exec`, `ref`, `call`) + Typed Tools (`<ns>_<fn>`) kèm JSON Schema & `ToolAnnotations` + validate tên namespace (`mcp/tools.rs:145-166`): **`core`** mở rộng lên **18 NS** (+`rewrite`, `hook`, `persona`, `out` = **99 typed + 6 = 105 tools**), **`all`** (**230 typed + 6 = 236 tools**), **`none`** (6 tools), hoặc danh sách namespace phẩy. |
| **Resources & Templates** | **5 static:** `kage://events` (`?since=N`, ≤200/lần), `kage://issues`, `kage://jobs`, `kage://map`, `kage://session`. **4 templates (+1 mới):** `kage://ex/{id}`, `kage://iss/{id}`, `kage://job/{id}`, **`kage://out/{id}`** (`mcp/resources.rs:27-103`). |
| **Subscriptions & Redaction** | Subscribable: `kage://events`, `kage://jobs`, `kage://issues`, `kage://job/{id}`, `kage://iss/{id}`. Bắt buộc redact mọi credential trước khi phát notification (`mcp/events.rs:24-85`). |
| **Approval Elicitation & Tasks** | 4 chế độ `--approve`: `auto`, `none`, `sends`, `mutates` (tôn trọng `d.effect_of(&args)` gồm `.escalates()` & `.dynamic_effect()`, SHA-256 canonical JSON nonce, TTL 600s, khóa cross-session override `mcp/tools.rs:260-285, 360-380`). `job_start`/`restart`/`resume` trả về `CreateTaskResult` (`mcp/tasks.rs:14-133`). |

---

### 4.6. Ma trận WebSocket & SSE (Client / Server) — Cập nhật `HEAD e2d9036`

| Khả năng WebSocket / SSE | Burp Suite Pro | Proxy / Engine | Daemon RPC | CLI `kage` | Desktop UI | Bằng chứng & Lưu ý còn lại |
|---|---|---|---|---|---|---|
| **1. Liệt kê live & recorded WS + SSE History** | ✅ WS *(không có SSE viewer)* | ✅ `ws_live.rs` + SSE capture + SQLite | ✅ `ws.ls [--all --live --url --kind --limit --cursor]`, `ws.messages`, `ws.message` | ✅ `kage ws ls [--all]`, `ws messages`, `ws message` | ✅ Proxy › WebSockets (**`WS \| SSE \| All`**, `Open event stream` từ History, Frame Viewer) | `proxy.rs:494-495, 2963, 3056-3060`, `websocket.rs:29-32, 87-104` |
| **2. Inject Live WS (`c2s` & `s2c`) + Repeat `--from-seq --wait`** | ✅ | ✅ `WsInject` | ✅ `ws.send` (`to=server\|client`, `--from-seq`, `--wait ≤30s`) | ✅ `kage ws send ID MSG [--to client] [--binary] [--from-seq N] [--wait MS]` | ✅ `To server`/`To client` + 5 loại frame + auto-poll | Đủ kiểm tra DR-1, budget, placeholder expansion |
| **3. Persistent Owned WS Repeater (`ws.open`/`ws.close`)** | ✅ Connect/Disconnect/Reconnect | ✅ `ws_client.rs` | ✅ `ws.open` (`--from`, `--set-header`, `--persona`, `--hooks`, **`--fingerprint profile:<id>`**), `ws.close` | ✅ `kage ws open` *(alias `ws connect`)*, `ws close` | ✅ `WsRepeater` + **Named Fingerprint dropdown** (`ws_repeater.rs:980-998`) | Còn 2 lưu ý nhỏ: tab `from` chưa cho sửa headers trước Reconnect (`:134-144`); close code mới check `u16` phía UI (`:110-118`) |
| **4. Scripted 1-shot WS Replay + Intercept + Rewrite/Hooks + WS Intruder** | 🟡 WS Intruder cần ext | ✅ `ws_replay.rs`, `intercept.rs`, `kage-rewrite`/`kage-hook` | ✅ `http.ws`, `icpt.on --websocket --ws-dir`, `rewrite.*` (`ws_message`), `hook.*`, `job.start kind=ws_intruder` | ✅ `kage ws replay`, `icpt on --websocket`, `rewrite`/`hook`, `job start ws_intruder` | ✅ Intercept WS, M&R Test WS, `Scripts › Hooks` (WS `seq` test), **Intruder `WebSocket` + `WsTranscript`** (9 generators, per-set process, Grep) | `Duplicate` tab WS Intruder còn bug rớt `handshake`/`prelude`/`idle` (`intruder.rs:1939-2016`) |

---

### 4.7. 5 Độ lệch & Edge Case MỚI / CÒN SÓT trong CLI & Daemon Contract (`HEAD e2d9036`)

> *Toàn bộ 8 lỗi CLI/Daemon Contract của Lần 5 đã được đóng ở `c11e8c9` & `d0041e6` (chi tiết Mục 6.1); dưới đây là 5 điểm lệch mới phát hiện sau đợt mở rộng 26 RPC mới:*

1. **[MEDIUM — DOC/AGENT DISCOVERABILITY DRIFT] `skills/kage/SKILL.md` thiếu tài liệu cho 10 năng lực mới ra mắt**:
   - `SKILL.md:65` chỉ nêu `history rm --hosts` / `--all`, thiếu `--ids` mới (`history.rs:1399`).
   - `SKILL.md:69` chưa nêu **`http.send_group`** (`sequence`/`parallel`/`single_packet`) & **`http.profiles`**; `SKILL.md:82` chưa nêu runtime listeners **`listen.{add,ls,rm}`** (`listen.rs:182-250`); `SKILL.md:84` chưa nêu generator **`wordlist:NAME`** & **`intruder.wordlists`**; `SKILL.md:88` thiếu **`import burp`** & **`import mitm`**; `SKILL.md:91` thiếu **`authz_live`**; `SKILL.md:92` ghi `--format sarif|json|md|html` thiếu **`pdf`** (`--browser`); `SKILL.md:93` thiếu **`oast get`**; `SKILL.md:100` thiếu **`pack backup`**.
2. **[MEDIUM — MIXED LEADING/TRAILING `--remote` + `--token-file` BUG] `main.rs:308-313` fail khi trộn cờ trước và sau external verb**:
   - Gọi `kage --remote 127.0.0.1:9999 ws ls --token-file /path/control.token`: Clap gán `cli.remote = Some(...)` và để `--token-file` lọt vào `Cmd::External(words)`, khiến `main.rs:312` gọi `remote_token(None)` và thoát exit 2 (`--remote needs --token-file`) **trước** khi `domain::globals(words)` kịp tách `--token-file` ở `main.rs:334`! (Đặt cả 2 cờ cùng trước hoặc cùng sau verb thì chạy bình thường.)
3. **[MEDIUM — CI PLAN HANGS ON `authz_live`] `kage plan` chấp nhận `kind: authz_live` ở `plan check` nhưng treo vĩnh viễn khi `plan run`**:
   - `crates/kage/src/plan.rs:213-229` lấy danh sách `kinds` trực tiếp từ enum `job.start` (nay gồm 8 kinds kể cả `authz_live`). Tuy nhiên `authz_live` là passive daemon job không tự kết thúc (`"stop it with job.cancel"`), nên `plan run` đợi tuần tự cho đến khi quá hạn `timeout` (mặc định 60 phút) rồi mới hủy với exit 8.
4. **[LOW — `is_set_spec()` THIẾU `wordlist:`] `crates/kage/src/domain.rs:186-193`**:
   - `payloads.rs:62, 65` bổ sung generator thứ 9 **`wordlist:NAME`**, nhưng `domain::is_set_spec()` chỉ liệt kê 8 tiền tố cũ (`num`, `date`, `null`, `chars`, `list`, `file`, `url`, `xss`), thiếu `"wordlist"`.
5. **[LOW — DOC DRIFT] `crates/kage-daemon/src/cli.rs:101-103` & `README.md`**:
   - `README.md` chưa cập nhật `import.burp`/`mitm`, `listen.*`, `issue.report --format pdf`, `http.send_group`, `authz_live`, `Scripts` / `environment.*` / `file.*` / `snippet.*`. Ngoài ra `domain.rs:133` cố ý yêu cầu bọc object array thành `[{...}]` (nên 1 object đơn `--messages '{...}'` vẫn thành string nếu không bọc `[...]`).
   - *(Ghi chú: `--control-tcp` loopback-only và Desktop UDS-only đã được chốt chính thức tại **`DR-12`**, không còn tính là bug.)*

---

## 5. Đối chiếu tiến độ thực tế so với Spec nội bộ (`docs/design/00..09`)

| Tài liệu Spec | Khối lớn ĐÃ hoàn thiện trong `app/src/` (`HEAD e2d9036`) | Khối lớn trong Spec VẪN CHƯA có *(tách riêng `DR-*`)* |
|---|---|---|
| `01-shell-and-navigation.md` | Title bar (Project/Intercept/Scope), Launcher (+`.kpack` passphrase), 15 Top Tabs (**13/15 rời** + **Hide/Reorder/Pin**), **24 Custom Hotkeys (`Shortcuts`)**, Command Palette (54–55 lệnh), **Global Search (`⌘⇧F`)**, **Partial Bidirectional Inspector (Query/Headers/Cookies/Form)**, Event Log & All Issues drawers (`oast_unseen` rời đã đồng bộ) | Drag-reorder top tabs, **Editable Inspector cho JSON/Multipart/Start-line/JWT**, **Notes / Custom Actions rail** trên `MessageView`, Global Search mode `kage-query` + preview inline |
| `02-dashboard-and-scanner.md` | Dashboard Tasks, **Live Audit/Capture Pause & Inline Config**, **`New Scan` Wizard (`scan_launch.rs`, `job.start kind=scan`)**, **Issue Triage (`issue.set`) + Manual Issue (`issue.add`) + 5-Format Report Export (`issue.report` gồm PDF)**, **52 active checks (`browser.trace` thật) + 19 passive scripts** | **`Audit items` sub-tab** (job detail vẫn JSON thô), bấm mở `Recent requests`, `New Live Task` modal, scan job `Issues` tab |
| `03-target-sitemap-scope.md` | **3-pane Site Map (Tree \| Contents \| Issues) + 8-mục Context Menu**, **Scope Live `scope.check` & `scope.audit`**, `Target › Issue definitions` (163 rules + Alert Filters), `Import API Definition…`, **Discover Overhaul (Multi-seed/SPA/3 Wordlists/Recursive 0..3/Pause-Cancel-Restart)** | **`Crawl paths` view**, render `MapNode.n`/`m` & severity dots trên tree, 4 cột mới & filter bar trong Site Map, soft-404 calibration trong Discover |
| `04-proxy-and-traffic.md` | Per-phase Intercept (`--ws-dir`/`keep_length`/`reencode`/`icpt.annotate`), **HTTP History 16 cột (`Protocol`/`TLS`/`IP`) + Column Hide/Reorder + Saved Filter Presets + `⌘A` + `history.rm --ids` + `kage-query` 30 keys + `All history` + Push `rows: true` + `Rewrite trace`**, **WS & SSE History (`WS \| SSE \| All`)**, **Match & Replace (+7 Presets + Map Local/Remote + Rich Matchers)**, **HAR/Burp/mitmproxy Import** | `Remove from scope` & bulk HAR export theo selection, lưu độ rộng pixel cột, Response status matcher (ngoài Rhai) trong Intercept, `icpt.show`/`sources`, CA Keychain Trust UI |
| `05-intruder.md` | **3 modes (`Classic` + `Turbo Rhai` + `WebSocket` `ws_intruder`)**, **9 Payload Generators (+`file:`/`date:`/`chars:`/`wordlist:`/`url:`/`xss:`)**, **Per-set Processing + `skip:REGEX`**, **Resource Pool (`pool.ls`)**, **Grep-Match/Extract**, **Redirects & Retries**, **200k Results Workspace (+Filter/Context menu/Baseline Diff/CSV+JSON Export/Rename+Dup+Close tab)** | XML/multipart `Auto §`, inline tạo/sửa `pool.*`, decode processing rules, multi-select kết quả & export theo filter, lưu bền tab Intruder qua restart |
| `06-repeater-and-inspector.md` | HTTP + Persistent WS + **gRPC & GraphQL Schema Browsers + `graphql.recover` + `.pb`**, **Tab Groups + Drag Reorder**, **`Send Group` (`sequence`/`parallel`/`single_packet`)**, **Follow Redirects**, **Named Fingerprint Profiles (`http.profiles`)**, Inline Diff + Reflections, Editable Inspector (4 mục), Editable UTF-8 Hex, Render tab (`DR-16`) | Group-level Rename/Color/Delete, `max_redirects` input & hop-by-hop viewer, Binary Hex Editor, Editable JSON/Multipart/JWT Inspector, sửa handshake headers WS `from` trước Reconnect |
| `07-core-utilities.md` | **Decoder (104 ops, `OpForm`, `unbake`, Hex edit, Saved Recipes, Send to)**, **Comparer (Side-by-Side Sync Scroll, Words/Lines/Bytes, Ignore options, Prev/Next)**, **Sequencer (Entropy/Bit `BarChart`, FIPS 140-2, 5 locations, History, Pause/Analyze, Export)**, **Collaborator (`oast.*` 4/4, Payloads pane, Labels, Export)**, **Logger (`All history`, Tools, Presets, Capture, Clear/Export, `audit.ls`)**, **Organizer (`8/8`, Colors, Tags, Rename, Search, Export)** | Live cascading Decoder, Sequencer settings & bit-transitions chart, Comparer in-view mode switch & `Swap`, Logger capture dừng ghi DB, Organizer sửa req/resp & tìm xuyên collection |
| `08-kage-power-tabs.md` | **`Scripts` top-level tab (Exec REPL, Script Jobs, Snippets + Custom Scan Checks, Environments `{{env:}}`, Hosted Files, Hooks/Taps + `local_rpc` pill)**, **Browser (`19/21` RPC: 6 sections + `Engine…`)**, **Identity 8 sub-tabs (`Personas` macros, `Recorder` step edit, `Accounts` `otp_set`+FUJIN, `Secrets` Reveal+Seal/Unseal, `Passkeys` `9/9`, `Mail` `wait`+Unmatched, `Captcha` `4/4`, `Authz` `authz_live`+Matrix Diff)** | `out.read` cho Exec >16 KiB spill, `Pause`/`Resume` Script Jobs, sửa in-place Hosted Files, `hook.test` visual Diff & Taps hit table, Authz Pause/Resume + URL/Method/Verdict filter, Browser active fault-injection warning banner |
| `09-settings-modals-shortcuts.md` | **11 Settings pages (+`Project` & `Shortcuts`)**, **Runtime Listeners (`listen.*` 3/3, 7 loại)**, **mTLS CRUD (`net.cert_*`, PEM/P12/PKCS#11)**, **Promote Temp Project**, **Linked Projects (`links.toml`)**, **Auto/Manual `.kpack` Backup & Export**, **24 Custom Hotkeys**, Detachable windows (13/15) | **CA Certificate Export & OS Keychain Trust UI**, structured tables cho `net.*` (8 RPC) & `pool.*` (2 RPC), **MCP/Agent Approval Queue UI**, WireGuard listener UI, `Layout & startup` startup controls, `Follow System` theme *(DR-7..DR-17 đã hoãn chủ đích)* |

---

## 6. Danh sách lỗi cụ thể, giới hạn cứng & điểm nghẽn (Đã kiểm chứng trên `HEAD e2d9036`)

### 6.1. Các lỗi từ Lần 5 (`c60f481`) ĐÃ ĐƯỢC ĐÓNG trong `5a1796f..e2d9036`

- ✅ **[CLI/DAEMON — ĐÓNG SẠCH 8/8 LỖI LẦN 5 (`c11e8c9`, `d0041e6`)]**:
  - `rewrite.test` chuyển sang `Effect::Reads` + `.escalates("reveal", Effect::Mutates)` (`rewrite.rs:957`); `issue.report` thêm `.dynamic_effect` (`report.rs:289`); `history.rm` thêm `--ids` (`history.rs:1399`); `SKILL.md` sửa cú pháp `history rm` & số lượng `52 checks over 91 rules`.
  - `domain::globals()` hỗ trợ trailing `--remote`, `--token-file`, `--project` (`domain.rs:586-655`, `main.rs:346-381`).
  - `oast listen` đưa vào `local_verb()` → chặn đúng cả `--remote` và `--project` (`main.rs:248-257, 434`).
  - `plan.rs:124-128` và `verbs.rs:845-852` (`show --proto`) tôn trọng `client::remote().is_some()`.
  - `domain::coerce()` bảo vệ `--set-header`/`--headers`/`--sets` khỏi tách `,` và hỗ trợ `map` kiểu `k=v` (`domain.rs:263-299`).
  - `kage ls` thêm `--q-opts` & `--no-count` (`verbs.rs:204-208, 504-514`); `kage-rpc` ánh xạ đủ gRPC status ↔ exit codes (`error.rs:59-70`).
  - MCP `core` mở rộng lên 18 NS (+`rewrite`, `hook`, `persona`, `out`), thêm `kage://out/{id}`, validate `--tools` (`mcp/tools.rs:24-27, 145-166`).
- ✅ **[DESKTOP — ĐÃ SỬA TỪ LẦN 5]**:
  - `httpx.rs:297-308` (`target_url` nối `/` trên target tương đối), `api_client.rs:1423-1448` (hết raw JSON quotes ở GraphQL introspection), `desktop.rs:1241-1250` + `tool_window.rs:111-114` (`oast_unseen` nhận biết Collaborator ở cửa sổ rời), `identity/mail.rs:91-97, 499, 570` (tách `check_task`/`wait_task` khỏi `action_task`).
- ✅ **[UNSTAGED WIP ĐANG VÁ TRÊN `HEAD e2d9036` (10 file, `+65/-27 LOC`)]**:
  - Đã sửa 4 lỗi `live::call(..., true → false, ...)` (RO thay vì RW) tại `shell.rs:861` (`issue.set`), `pack_export.rs:154` (`pack.export`), `issue_forms.rs:379` (`issue.report`), `identity/recorder.rs:579` (`persona.set`); sửa `passkeys.rs` deserialize COSE numeric `alg` (`-7`/`-8`/`-257`); tách `ls_task` ở `net_settings.rs:90, 172`; chuẩn hóa thứ tự modifier macOS `⌃⌥⇧⌘` ở `actions.rs:167-177`; sửa singular `"1 redirect"` ở `repeater.rs:1815`; xóa `save_error` sau chọn folder ở `project_settings.rs:261`.

### 6.2. Độ lệch CLI / Daemon Contract CÒN TỒN ĐỌNG (`HEAD e2d9036`)

1. **[MEDIUM — DOC DRIFT]** `skills/kage/SKILL.md` thiếu tài liệu cho 10 năng lực mới (`history.rm --ids`, `http.send_group`, `http.profiles`, `listen.*`, `intruder.wordlists`/`wordlist:`, `import.burp`/`mitm`, `authz_live`, `issue.report --format pdf`, `oast.get`, `pack.backup`).
2. **[MEDIUM — MIXED REMOTE FLAGS]** `crates/kage/src/main.rs:308-313` đọc `cli.token_file` trước `domain::globals(words)` (`:334`), làm hỏng tổ hợp leading `--remote ADDR` + trailing `--token-file PATH` trên external verb.
3. **[MEDIUM — CI PLAN HANG]** `crates/kage/src/plan.rs:213-229` không loại trừ `authz_live` khỏi danh sách job chạy tuần tự, khiến `plan check` pass nhưng `plan run` treo tới hết deadline (exit 8).
4. **[LOW — GENERATOR PREFIX]** `crates/kage/src/domain.rs:186-193` (`is_set_spec`) thiếu `"wordlist"` so với `payloads.rs:62, 65`.
5. **[LOW — README DRIFT]** `README.md` chưa cập nhật các tính năng mới ở nhóm `listen.*`, `import.burp`/`mitm`, `pdf` report, `Scripts`/`environment`/`file`/`snippet`, `http.send_group`, `authz_live`.

### 6.3. Bug & điểm nghẽn Desktop App CÒN TỒN ĐỌNG (`HEAD e2d9036` + sau 10 file unstaged WIP)

#### A. Bug MỚI mức High (cần sửa ngay ở P0)
1. **[HIGH — `app/src/sequencer.rs:342, 530-535`] `Sequencer › From history` luôn thất bại với `read_only`**: `analyze()` truyền `rw = false` (RO session) cho `seq.analyze`, nhưng khi đọc traffic (`host` không kèm `tokens`/`job`), daemon `call_guard()` (`crates/kage-daemon/src/fns/mod.rs:76, 95-112`) xếp là `Effect::Mutates` + reveal và luôn từ chối.
2. **[HIGH — `app/src/identity/recorder.rs:562-579`] `Login Recorder › Save to persona` âm thầm xóa sạch dữ liệu persona cũ**: Unstaged WIP mới sửa dòng `:579` (`persona.set`), nhưng dòng `:564` ngay phía trên vẫn gọi `live::call(&mut api, true, "persona.show", {"key": key, "reveal": true})` với `ro = true`! Daemon từ chối `reveal: true` trên RO session, `if let Ok(current)` nuốt lỗi, và `persona.set` ghi đè làm mất toàn bộ `headers`, `jar`, `refresh_on`, `logged_in`, `logged_out` cũ!
3. **[HIGH — `app/src/project_settings.rs:101-110`, `actions.rs:466-480`, `settings.rs:606-609`] Global keystroke hijack khi quên hủy `Record` shortcut**: `cx.intercept_keystrokes` chỉ kiểm tra `recording.is_some()` (không kiểm tra `overlay == Some(Overlay::Settings)` hay `page == Page::Shortcuts`), và đóng Settings / chuyển trang không reset `recording` → phím tiếp theo ở bất kỳ đâu bị nuốt và gán đè hotkey.
4. **[HIGH — `app/src/settings.rs:333-347`] `Settings › Reset preferences` không rebind hotkeys & không reset `ViewPrefs` global**: Reset `self.store.prefs` nhưng quên gọi `self.rebind(cx)` và `cx.set_global(self.store.prefs.view.clone())`, khiến phím tắt cũ và presets/cột cũ vẫn còn hiệu lực đến khi khởi động lại.
5. **[HIGH — `app/src/repeater.rs:1549, 1839-1845, 2465`] `Repeater › Send group` (`http.send_group`) không thể hủy**: `cancel()` chỉ xóa `tab.sending` mà không xóa `self.group_task`, và nút `Cancel` bị `.disabled(!sending)` không xét `self.group_task.is_some()`.
6. **[HIGH — `app/src/discover.rs:402, 408, 496-504`] `DiscoverView::recurse` hủy lẫn nhau khi ≥2 job đệ quy hoàn tất cùng lúc**: Vòng lặp `for id in finished` ghi đè 1 slot `self.recurse_task` duy nhất sau khi đã xóa `id` khỏi `self.recursion`, làm rớt các nhánh đệ quy còn lại; `self.child_tasks` (`:467`) không dọn task đã xong.

#### B. Bug MỚI mức Medium
7. **[MEDIUM — Cross-project state leaks khi chuyển project]** `desktop.rs:1104-1134` không reset `live_cfg`, `global_search`, `scan_launch`, `new_issue`, `report`, `pack_export`, `settings.net`, `scope_audit`, `scope_verdict`, `issue_marked`. Đặc biệt **`identity/secrets.rs:208-225` không xóa `self.revealed` plaintext** (rò secret sang project khác nếu trùng label!), cùng `reset()` thiếu dọn state ở `authz.rs:241-265`, `browser.rs:268-275` (đổi profile không xóa bảng Cookies/Storage/Console/WebAuthn/Passkeys), `discover.rs:470-484`, `sitemap.rs:449-460`, `decoder.rs:376-382`, `collaborator.rs:237-252`, `accounts.rs:274-287, 362-379`, `personas.rs:362-389`, `scripts.rs:391-420`, `organizer.rs:374-392, 425-429`.
8. **[MEDIUM — `app/src/message.rs:810-817, 899-907, 438, 2106-2108`] Sticky `Mode::Render` & lỗi CRLF `is_html()`**: Chọn exchange non-HTML khi đang ở `Mode::Render` không reset mode (chạy `pretty::html_text` không có `VIEW_MAX` cap trong khi tab bar ẩn `Render` và tô sáng `"Pretty"`!); `is_html()` dùng `text.find("\n\n")` nên sai trên editable HTTP có CRLF `\r\n\r\n`.
9. **[MEDIUM — `app/src/desktop.rs:677, 737`] Event Log unread indicator kẹt `false` lúc khởi động**: Khởi tạo `drawer: None` nhưng lại gọi `events.set_open(true)` khiến chấm unread không bao giờ bật cho tới khi mở rồi đóng drawer Event Log ít nhất 1 lần.
10. **[MEDIUM — `app/src/intruder.rs:1939-2016, 2091-2112, 2262-2284, 3090-3109, 752-772`]** `Duplicate` tab WS Intruder đánh rơi `handshake`/`prelude`/`idle`/`update_length`; `validate()` lưu chỉ số `ix` thay vì `key`; `Load…`/`Browse…` ghi nhầm vào `view.active` nếu đổi tab giữa chừng; `Pool` dropdown không reload `pool.ls` khi mở.
11. **[MEDIUM — `app/src/scan_launch.rs:125-133, 287`]** Mở `ScanLauncher` từ inline script đặt `custom = 2`, lần sau mở `New scan…` bình thường không reset `custom = 0`; `pick_checks` ghi đè `self.load_task`.
12. **[MEDIUM — `app/src/sitemap.rs:295, 331-338, 388-405, 599-607`]** Context menu Site Map thao tác trên `v.selected` thay vì dòng vừa right-click; `"Active scan this branch…"` quét cả `host`; pane `Issues` lọc theo `host` thay vì nhánh.
13. **[MEDIUM — `app/src/project_settings.rs:64-77, 296-321`]** `save_temporary_as` gọi `daemon::stop` không khóa `self.ops` mutex (race với `shutdown`/`daemon_op`); `copy_tree` âm thầm bỏ qua symlink; `load_links`/`write_links` I/O đồng bộ trên UI thread.
14. **[MEDIUM — `app/src/sequencer.rs:385-401`, `app/src/httpx.rs:738-781`]** `Sequencer › Export Tokens (.txt)` luôn ưu tiên `self.job` cũ kể cả khi đang ở tab Manual/History; Editable Inspector `edit_cookies` chỉ đọc/sửa header `Cookie:` đầu tiên (sai trên HTTP/2 nhiều header `Cookie:`).

#### C. Bug cũ từ Lần 5 CÒN TỒN ĐỌNG & Bug nhỏ mới
15. **4 lỗi cũ trong `app/src/httpx.rs`**: `split()` hỏng trên mixed `\r\n\n`/`\n\r\n` (`:16-27`), `Snippet::Raw` bỏ qua `update_length` (`:235-237`), `Snippet::Python` đè header trùng & lỗi `UnicodeEncodeError` non-Latin1 (`:262-279`), `Snippet::Curl` xuất `-H 'Name: '` thay vì `-H 'Name;'` (`:251-253`).
16. **Thiếu typed `.sort_key` trên các bảng số/thời gian**: Vẫn sót tại `identity/secrets.rs:275-321` (`Secrets.Updated`, `Vault audit.Time`), và thêm ở `organizer.rs:496-525` (`#`/`Status`/`Length`), `authz.rs:559-577` (`#`/`Status`/`Similarity`), `passkeys.rs:368-380` (`Sign count`), `mail.rs:287-303` (`Messages`), `captcha.rs:236-245` (`Solved`/`Failed`/`Reports`), `hooks.rs:530, 562-565`, `browser.rs:411, 717` (`PID`/`Expires`), `personas.rs:436-447`, `history/table.rs:215` (`Col::Ip`).
17. **Các lỗi nhỏ cũ vẫn còn**:
    - Event Log lệch UTC ở bảng (`shell.rs:627`) vs Local ở detail (`:821`), `e.kind` case-sensitive (`events.rs:102`).
    - `Typeset` px cố định không scale theo `ui_size` (`theme.rs:46-78`, + `tab_active` hardcode vermilion `:265-266`); `Settings › Layout & startup` vẫn trống startup (`settings.rs:513-533`).
    - `Dashboard › Recent requests` tĩnh (`dashboard.rs:1108-1178`) & job detail JSON thô (`:1180-1211`); `dashboard.rs:482` hardcode tiêu đề `(all traffic)` kể cả khi `passive_scope == "in"`.
    - `identity/recorder.rs:625-658` vẫn mở khóa dropdown Profile/Account & ô URL khi đang ghi; `identity/authz.rs:1044` vẫn hiện `Status: 0` trong `row_detail`.
    - `message.rs:443` sai tổng byte khi Pretty body cắt ở 1 MiB; `pretty.rs:352-365, 426-430, 600-604` (`</script>` trong chuỗi & JS minify); `find.rs:149, 457-475` (`stop` trước debounce & `replace_all` thiếu `defer_in`); `inspector.rs:71, 155-173` (raw JSON quotes, >1 MiB rỗng); `ws_repeater.rs:110-118, 134-144` (close code RFC 6455 & headers tab `from`).
    - Rất nhỏ mới: `net_settings.rs:146` ô mật khẩu PKCS#12 không mask; `shell.rs:294, 301, 1427, 1451` hardcode text shortcut cũ; `match_replace.rs:1032` đọc file 10 MiB sync trên UI thread; `message.rs:952-969` rò file temp `kage-render-*.html`; `api_client.rs:508, 1331` rò `FindBar` subscription; `decoder.rs:954` ops optional-only bỏ qua `OpForm`; `scripts.rs:966` `job_timeout` nhận số âm; `collaborator.rs:781-795` `Clear` không xóa detail; `issue_forms.rs:335-341` không clamp `self.browser`; `global_search.rs:231` gọi `organizer.ls` (5.000 dòng) mỗi 400ms gõ phím.

---

## 7. Lộ trình đề xuất ưu tiên (Prioritized Roadmap — Cập nhật sau `e2d9036`)

### P0 — Vá cụm bug High/Medium mới phát sinh & 5 độ lệch CLI Contract (3–5 ngày)
> Mục tiêu: Đóng 100% lỗi mất dữ liệu / hỏng chức năng trên khối code vừa mở rộng (Mục 6.2 & 6.3A–B) và gom hoàn chỉnh các fix trong 10 file unstaged WIP.

1. **Vá 6 bug High Desktop (Mục 6.3A):**
   - `sequencer.rs:533`: truyền `rw = args.get("host").is_some()` (hoặc `true` khi đọc traffic) cho `seq.analyze` để mở khóa `From history`.
   - `identity/recorder.rs:564`: đổi `live::call(&mut api, true, "persona.show", ...)` → `false` (RW) để không âm thầm xóa `headers`/`jar`/`refresh_on`/`logged_in`/`logged_out` khi `Save to persona`, và khóa dropdown Profile/Account/URL khi đang ghi (`:625-658`).
   - `project_settings.rs:101-110`, `actions.rs:466-480`, `settings.rs:606-609`: hủy `recording` khi đóng Settings/chuyển trang và chỉ intercept keystroke khi đang mở `Settings › Shortcuts`; thêm `self.rebind(cx)` + cập nhật `ViewPrefs` global trong `settings.rs:333-347` (`reset()`).
   - `repeater.rs:1839-1845, 2465`: cho nút `Cancel` hủy cả `self.group_task`.
   - `discover.rs:408, 496-504`: dùng `Vec`/queue cho `recurse_task` thay vì 1 slot ghi đè lẫn nhau, và dọn `child_tasks` khi xong.
2. **Vá cụm bug Medium Desktop (Mục 6.3B):**
   - Hoàn thiện `reset_live()` (`desktop.rs:1104-1134`) và `reset()` từng view — ưu tiên số 1 xóa `secrets.rs` `self.revealed` plaintext & `browser.rs` `clear_inspect()`.
   - Sửa `desktop.rs:737` (không gọi `events.set_open(true)` khi `drawer: None`), sửa `message.rs:810-817, 899-907` (reset `Mode::Render` trên non-HTML + cap `VIEW_MAX` + dùng `httpx::parse` cho `is_html()`), sửa `intruder.rs` (`Duplicate` WS, `validate()` theo `key`, `Load…`/`Browse…` theo `key`, reload `pool.ls`), sửa `scan_launch.rs` reset `custom = 0`, sửa `sitemap.rs` right-click đúng dòng, khóa `self.ops` trong `save_temporary_as`, sửa `sequencer.rs` Export `.txt`, sửa `httpx.rs` multi-`Cookie:` & 4 lỗi cũ.
3. **Đóng 5 độ lệch CLI/Daemon Contract (Mục 4.7 & 6.2):**
   - `crates/kage/src/main.rs:308-360`: tách `domain::globals` trước khi kiểm tra `remote_token` để hỗ trợ trộn leading `--remote` + trailing `--token-file`.
   - `crates/kage/src/plan.rs:213-229`: từ chối `kind: authz_live` ở `plan check`/`run` với thông báo rõ ràng (passive job không tự dừng).
   - `crates/kage/src/domain.rs:186-193`: thêm `"wordlist"` vào `is_set_spec()`.
   - Cập nhật `skills/kage/SKILL.md` và `README.md` đầy đủ cho 10 năng lực mới (`history.rm --ids`, `http.send_group`, `http.profiles`, `listen.*`, `intruder.wordlists`/`wordlist:`, `import.burp`/`mitm`, `authz_live`, `issue.report --format pdf`, `oast.get`, `pack.backup`).

### P1 — Lấp nốt 15 RPC có ích & hoàn thiện các mảnh ghép UX còn thiếu (2–3 tuần)
> Mục tiêu: Đưa độ phủ RPC Desktop vượt **91% (>210/230)** và khép kín mọi khoảng trống thực dụng so với Burp Pro & Caido (trong ranh giới `DR-1..DR-18`).

1. **CA Certificate Export & OS Keychain Trust UI (`Settings › Connections & TLS`)**: Nút `Export CA (.pem)`, `Trust in Keychain` / `Untrust`, hiển thị trạng thái SHA-256 & Keychain (`kage ca` đã có sẵn backend).
2. **Structured Tables cho Networking & Resource Pools (`net.*` 8 RPC + `pool.*` 2 RPC)**: Thay các ô text raw trong `Settings › Connections & TLS` và `Rate limits & pools` bằng bảng CRUD (`net.route_*`, `net.pass_*`, `net.ca_*`, `net.verify`, `net.invisible`, `pool.set`/`rm`) + nút tạo/sửa Resource Pool ngay trong Intruder & Scanner.
3. **Dashboard `Audit items` + Clickable `Recent requests` & `Scripts › Exec` Spill Viewer (`out.read`)**:
   - Biến `Recent requests` thành dòng bấm mở được exchange; bổ sung bảng `Audit items` & tab `Issues` cho active scan job thay vì chỉ in JSON thô.
   - Bấm mở `kage://out/<n>` trong `Scripts › Exec` gọi `out.read`; thêm `Pause`/`Resume` trên `Scripts › Jobs`, chỉnh sửa in-place cho `Scripts › Files`, Visual Before/After Diff cho `hook.test` và bảng hit riêng cho `Live Taps`.
4. **Hoàn thiện Authz, Site Map & Discover**:
   - `Authz`: thêm `Pause`/`Resume`/`Restart`, cột `Method` & `URL`, lọc verdict pills (`BYPASS`/`DIFFERS`/`DENIED`/`PUBLIC`), 1-click Diff ở list view, nút `File as Issue`.
   - `Site Map`: render `MapNode.n`/`m` & severity dots trên tree, bổ sung 4 cột `Note`/`Edited`/`Proto`/`IP` & thanh filter, `Crawl paths` view, scan đúng branch exchanges.
   - `Discover`: thêm bộ lọc status/size/wildcard soft-404 calibration, context menu kết quả, dropdown `Browser profile` cho Crawl.
5. **Polish Utilities & Triage**:
   - Gắn `.sort_key` đầy đủ cho 10 bảng còn sót (Mục 6.3C #16); sửa Event Log UTC/Local + `e.kind` + Export; sửa `Typeset` scale theo `ui_size` & thêm `Follow System` theme + startup controls trong `Layout & startup`; nối `icpt.show`/`sources`, `secret.forget_derived`, `otp.code`; thêm `Remove from scope` & bulk HAR export theo selection ở History; thêm `MCP / Agent Approval Queue` UI (`docs/design/09`).

### P2 — Ergonomics Chuyên sâu (1 tháng)
> Mục tiêu: Đạt độ mượt và độ sâu tương đương Burp Suite Pro / Caido ở các workflow nặng.

1. **Full Bidirectional Inspector + Binary Hex Editor**: Mở rộng sửa trực tiếp sang JSON/Multipart body fields, Start-line attributes, `Set-Cookie`, JWT decode/edit, WS JSON frames; nâng Hex editor lên sửa byte nhị phân tùy ý (kèm cột offset + ASCII) cho cả `MessageView` và `Decoder`, và thêm Notes/Custom Actions rail.
2. **Global Search `kage-query` + Inline Preview + Mở rộng nguồn**: Hỗ trợ cú pháp `kage-query` trong `⌘⇧F`, điều hướng bàn phím ↑/↓/Enter, preview request/response inline, nhảy đúng item trong Organizer, mở rộng sang WS frames/Repeater/Collaborator/Scripts.
3. **Repeater & Intruder Polish**: Repeater thêm thao tác cấp Tab Group (Rename/Color/Delete), `max_redirects` + hop-by-hop viewer, truyền đủ `hooks`/`fingerprint`/`follow_redirects` cho `Send group`, và cho sửa handshake headers tab WS `from` trước Reconnect; Intruder thêm XML/multipart `Auto §`, decode processing rules, multi-select kết quả, export theo filter, và lưu bền tab Intruder qua restart.
4. **Decoder Live Cascade, Comparer In-View Switch & Sequencer Settings**: Sửa panel trên trong Decoder tự tính lại chuỗi bên dưới; Comparer cho đổi Words/Lines/Bytes & `Swap` ngay trong màn diff; Sequencer thêm pad/base64 settings & bit-transitions chart; Global Environment quick switcher trên titlebar/Repeater; thêm `WireGuard` vào Runtime Listeners UI và nút `Inspect .kpack` (`pack.show`) khi import.

> **Hạng mục đã chốt KHÔNG đưa vào Roadmap (theo `docs/decisions.md`):** Plugin/Extension SDK & Marketplace (`DR-7`), In-App AI Copilot (`DR-8`), Desktop Linux/Windows (`DR-9`), Windows CLI/Daemon (`DR-10`), Browser Web UI (`DR-11`), Desktop Remote Daemon (`DR-12`), Multi-user Realtime/RBAC (`DR-13`), PCAP Import (`DR-14`), Nuclei/BChecks/ZAP formats (`DR-15`), Embedded WebView HTML Render (`DR-16`), DOM Invader Interactive Panel (`DR-17`).
