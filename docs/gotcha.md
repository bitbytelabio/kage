# Gotcha audit — hằng số cứng, khớp chuỗi ngây thơ, lệch RFC

Đối chiếu trực tiếp với working tree (`main` @ `d4afc00`, 2026-12-15). Mỗi mục ghi **trạng thái xác minh**:
✅ đúng như mô tả · ⚠️ đúng một phần / cần chỉnh lại · ❌ không phải lỗi thực tế.

| # | Gotcha | Vị trí | Xác minh | Ưu tiên |
|---|---|---|---|---|
| 1 | `url_template` gom segment ≥24 ký tự thành `{token}` → `authz_live` dedupe mất endpoint | `crates/kage-query/src/url.rs:69-103`, `crates/kage-session/src/authz.rs:177-200` | ✅ | Rất cao |
| 2 | `CRED_HEADERS` 6 tên → probe `none` sót token / owner không được tính `had_creds` | `crates/kage-session/src/authz.rs:12-45`, `crates/kage-daemon/src/fns/jobs.rs:1720-1745` | ✅ (2 chiều) | Cao |
| 3 | `decode_body` không bỏ qua `identity` trong list | `crates/kage-proxy/src/encoding.rs:60-77` | ✅ | Cao |
| 4 | Export curl/python luôn bỏ `Host` | `crates/kage-proxy/src/export/snippet.rs:43-50,116-120,186,252` | ✅ | Cao |
| 5 | `mime_class` dùng `contains_ci("xml")`, fallback đuôi file thiếu | `crates/kage-query/src/mime.rs:80-124` | ⚠️ | Trung bình |
| 6 | `BODY_DEPENDENT_HEADERS` thiếu `Digest`/`Content-Digest`/`Repr-Digest` | `crates/kage-rewrite/src/rule.rs:84` vs `crates/kage-proxy/src/intercept.rs:368` | ✅ | Trung bình |
| 7 | `h2c` không bỏ header được `Connection:` chỉ định | `crates/kage-engine/src/h2c.rs:94-137` | ✅ | Trung bình |
| 8 | Bỏ qua `charset=` — `from_utf8_lossy` khắp nơi, `encoding_rs` chỉ dùng ở hook codec | 283 chỗ `from_utf8_lossy` trong `crates/` + `app/`; `encoding_rs` chỉ ở `crates/kage-hook/src/codec.rs:724-756` | ✅ | Trung bình |
| 9 | Cookie jar: không có PSL, không kiểm `__Host-`/`__Secure-` | `crates/kage-session/src/lib.rs:1185-1242` | ✅ | Trung bình |
| 10 | Spider bỏ `.svg`, không đọc `<base href>` | `crates/kage-scan/src/crawl.rs:19-23,69` | ✅ | Trung bình |
| 11 | Giải nén body `206 Partial Content` | `crates/kage-proxy/src/encoding.rs`, `store/query.rs:226`, `store/evidence.rs:114` | ⚠️ | Thấp |
| 12 | WebSocket qua H2/H3 Extended CONNECT (RFC 8441/9220) | `crates/kage-engine/src/websocket.rs:69-79`, `fingerprint/h2tap.rs:124-127`, `kage-quic/src/h3/spec.rs:11` | ❌ hiện tại | Thấp |

---

## 1. `url_template` gom quá tay → `authz_live` bỏ sót endpoint ✅

- `is_long` (`url.rs:69-73`) đổi mọi segment `[A-Za-z0-9_-]{24,}` thành `{token}`, không xét chữ số/entropy.
- Route tĩnh dài đúng 24 ký tự bị gộp: `organization-memberships`, `notification_preferences`, `customer-payment-methods` → `/api/v1/{token}`.
- `live_wanted` (`authz.rs:173-200`) dùng `METHOD host url_template` làm khoá `seen` → sau endpoint đầu, mọi route ≥24 ký tự cùng thư mục cha bị bỏ qua im lặng. Bảng index/site-map nhóm theo `url_template` cũng bị gộp sai.
- Liên quan: `ID_SEGMENT` trong `crates/kage-intruder/src/script/insertion.rs:51-53` dùng ngưỡng `{20,}` → `account-verification` (20 ký tự) bị coi là ID và thành insertion point `path:<n>`.

**Sửa:** chỉ ra `{token}` khi ≥24 ký tự **và** có dấu hiệu động (chứa chữ số, hoặc trộn hoa/thường, hoặc entropy cao); loại chuỗi toàn chữ thường nối `-`/`_`. Áp cùng heuristic cho `ID_SEGMENT`. Thêm test cho 3 route ví dụ trên.

## 2. `CRED_HEADERS` quá hẹp ✅ (lỗi hai chiều)

`authz.rs:12-19` chỉ có `cookie, authorization, x-api-key, x-auth-token, x-csrf-token, x-xsrf-token`. Caller `jobs.rs:1720-1745`:

- **False positive:** owner gửi `cookie` + `x-access-token` → `strip_creds` chỉ bỏ `cookie`, probe `none` vẫn mang `x-access-token` → `200` giống owner → `UnauthSame`.
- **False negative:** owner chỉ dùng `x-access-token`/`api-key`/`dpop`… → `had_creds == false` → `is_finding()` luôn `false` (`authz.rs:94-96`) → không bao giờ báo IDOR/missing-auth.

Thiếu điển hình: `api-key`, `x-access-token`, `x-session-token`, `x-amz-security-token`, `dpop`, `csrf-token`, `x-hasura-admin-secret`, `proxy-authorization`.

**Sửa:** mở rộng list mặc định + khớp hậu tố (`-token`, `-api-key`, `-auth`, `-jwt`, `-session`, `-secret`; loại `sec-*`, `accept-*`), cho phép khai báo thêm qua config (`authz.cred_headers`).

## 3. `decode_body` không bỏ qua `identity` ✅

`encoding.rs:60-77`: vòng lặp gán `single_enc = Some("identity")` ở token đầu, gặp `gzip` thì `return None`. Với `Content-Encoding: identity, gzip` (hợp lệ), FTS index (`store/query.rs:226`, `encoding.rs:339`), evidence (`store/evidence.rs:114`), intercept (`intercept.rs:1766`), internal page (`internal_page.rs:204`) đều không giải nén. Trong khi `content_coding` (`:124`) và `decoding_reader` (`:402`, có test `"identity, gzip"` ở `:454`) xử lý đúng.

**Sửa (tối thiểu):** `if tok.eq_ignore_ascii_case("identity") { continue; }` trong vòng lặp. Lâu dài: cho `decode_body` dùng `content_coding` để một nguồn sự thật.

## 4. Export curl / python vứt `Host` ✅

`CLIENT_SET_HEADERS` (`snippet.rs:43-50`) chứa `host`; `render_curl` (`:186-191`) và `render_python` (`:251-254`) bỏ qua mọi header trong đó. `render_http` thì giữ. PoC Host header injection / password-reset poisoning / vhost routing (`Host` ≠ authority URL) mất tác dụng khi copy as curl/python.

**Sửa:** chỉ bỏ `Host` khi đúng một dòng và `value.eq_ignore_ascii_case(uri.authority())`; ngược lại xuất `-H 'Host: …'` / `headers={"Host": …}`. Lưu ý: python `requests` merge header trùng tên → cần cảnh báo khi có nhiều `Host`.

## 5. `mime_class` ⚠️

`mime.rs:105-123`:

- ✅ `contains_ci(ct, "xml")` bắt cả `application/vnd.openxmlformats-officedocument.*` (`.docx/.xlsx/.pptx` — zip nhị phân) → `Mime::Xml`.
- ✅ Fallback đuôi file khi thiếu `Content-Type` (`:82-103`) không có `wasm`, `pdf`, `zip`, `mp4`, `mp3`, `map`, `txt`… → `Mime::Unknown` (không lọc được).
- ❌ `image/svg+xml` → `Images` là **chủ ý** (có test `:137`), không phải lỗi.

**Sửa:** tách `type/subtype`, khớp `+xml`/`+json` theo suffix và danh sách subtype cụ thể thay vì `contains`; bổ sung đuôi file fallback (`OtherBinary`/`OtherText`). Nên dùng chung logic với `kage-proxy` (`is_binary_body`).

**Đã sửa:** `mime_class` tra bảng `kage-mime` (`lookup`: alias + `+suffix`; `by_extension` cho fallback đuôi file); DOCX/XLSX/PPTX → `OtherBinary`. `is_binary_body` đã bị thay bằng `kage_mime::is_binary` trên cùng bảng.

## 6. Hai danh sách header phụ thuộc body lệch nhau ✅

- Intercept `STALE_ON_BODY` (`intercept.rs:368-374`): `Content-Length, Content-Md5, Digest, Content-Digest, Repr-Digest` (+ `ETag`, `Content-Encoding` xử lý riêng ở `:357-360`).
- Rewrite `BODY_DEPENDENT_HEADERS` (`rule.rs:84-85`): `Content-Length, Etag, Content-Md5, Content-Encoding` — dùng ở `kage-rewrite/src/engine.rs:651` và `kage-proxy/src/rewrite/hooks.rs:561,613`.

→ Match&Replace / hook sửa body giữ nguyên `Digest`/`Content-Digest`/`Repr-Digest` cũ (RFC 9530) → server/gateway kiểm digest sẽ từ chối.

**Sửa:** một hằng dùng chung (vd. trong `kage-http`) gồm cả 3 header digest.

## 7. `h2c` sót hop-by-hop do `Connection:` chỉ định ✅

`stream1_fields` (`h2c.rs:94-137`) chỉ lọc 7 tên tĩnh và bỏ luôn `Connection`. Sau đó `forward/request.rs:205-214` tìm `nominated_hop` từ `Connection` — nhưng header này đã bị h2c xoá → header kiểu `Connection: X-Foo` + `X-Foo: …` đi thẳng lên upstream (vi phạm RFC 9110 §7.6.1).

**Sửa:** trong `stream1_fields`, gom token của `Connection` (trừ `close`/`keep-alive`/`upgrade`/`http2-settings`) và bỏ các header tương ứng.

## 8. Bỏ qua `charset=` ✅

`encoding_rs` được khai trong workspace nhưng chỉ dùng ở `kage-hook/src/codec.rs`. Store/FTS, grep, pretty view, scanner, app đều `String::from_utf8_lossy` → trang `Shift_JIS`/`windows-1252`/`GBK`/`EUC-KR` thành `�` trong index và matcher.

**Sửa:** helper `decode_http_text(content_type, body) -> Cow<str>`: BOM → `charset=` (qua `Encoding::for_label`) → `<meta charset>` (HTML) → UTF-8 lossy. Áp trước ở FTS index (`encoding.rs:343`, `store/query.rs`) và passive scan.

## 9. Cookie jar thiếu PSL và cookie prefix ✅

`parse_set_cookie` (`kage-session/src/lib.rs:1191-1217`):

- Chỉ chặn domain một nhãn (`!d.contains('.')`) → chấp nhận `Domain=co.uk`, `com.vn`, `github.io`, `vercel.app` → persona gửi cookie chéo tenant trên hosting dùng chung. Repo chưa có dependency PSL.
- Không kiểm `__Host-` (bắt buộc `Secure`, `Path=/`, không có `Domain`, origin https) và `__Secure-` (bắt buộc `Secure`, origin https) → nhận cookie mà browser thật loại.
- Ghi chú: `cookie_header` (`:1287`) dùng `sort_by_key` (stable) nên cookie cùng độ dài path giữ thứ tự trong jar — **không phải lỗi**, miễn là jar giữ thứ tự tạo khi ghi đè.

**Sửa:** thêm kiểm prefix (~15 dòng) + crate PSL (vd. `psl`) cho bước `Domain=`.

## 10. Spider bỏ SVG và `<base href>` ✅

- `SKIP_EXT` (`crawl.rs:19-23`) có `"svg"` → không fetch SVG (có thể chứa `<a xlink:href>`, `<script>`, bề mặt XSS/XXE).
- `links()` (`crawl.rs:69`) resolve link tương đối theo URL trang; không có xử lý `<base href>` → SPA đặt `<base href="/portal/">` bị crawl sai đường.

**Sửa:** bỏ `"svg"` khỏi `SKIP_EXT` (parse như XML/HTML); với `text/html`, đọc `<base href>` đầu tiên để làm base hiệu lực (chỉ chấp nhận http/https).

## 11. Giải nén `206 Partial Content` ⚠️ (thấp)

Không caller nào của `decode_body`/`decoding_reader` xét status `206` hay `Content-Range`. Tuy vậy:

- `gzip`: có kiểm magic `1f 8b` (`encoding.rs:83`) → mảnh giữa luồng trả `None`, an toàn.
- `deflate`/`br`/`zstd`: không có magic check; `read_bounded_partial` có thể trả vài byte rác trước khi lỗi → FTS/evidence chứa rác.

**Sửa:** bỏ qua giải nén khi status `206` và `Content-Range` không bắt đầu từ byte 0.

## 12. WebSocket qua H2/H3 Extended CONNECT ❌ (hiện chưa phải lỗi)

- `is_ws_upgrade` (`websocket.rs:69-79`) chỉ nhận HTTP/1.1 Upgrade.
- MITM server phía browser (hyper) **không** bật `enable_connect_protocol` (không có lời gọi nào ngoài `h2tap.rs`), nên browser không thể mở WS trên H2 tới kage và tự dùng HTTP/1.1.
- `h2tap.rs:124-127` chỉ replay SETTINGS của fingerprint phía **upstream** (client→server), không ảnh hưởng client-facing.
- `SETTINGS_ENABLE_CONNECT_PROTOCOL` trong `kage-quic/src/h3/spec.rs:11` chỉ được định nghĩa, **không được dùng**.

→ Rủi ro chỉ xuất hiện nếu sau này bật Extended CONNECT phía client-facing mà chưa nối `:protocol = websocket` vào `websocket_start`. Nên thêm test/guard để giữ bất biến này.

---

## Thứ tự đề xuất

1. **#1 + #2** (authz đúng/sai) — ảnh hưởng trực tiếp kết quả kiểm thử phân quyền.
2. **#3 + #4 + #6 + #7** — sửa nhỏ, rủi ro thấp, mỗi cái một vài dòng + test.
3. **#5 + #8 + #10** — cần helper dùng chung (MIME/charset).
4. **#9** — thêm dependency PSL.
5. **#11, #12** — guard/test phòng ngừa.
