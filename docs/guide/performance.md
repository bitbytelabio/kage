# Performance

Kage against mitmproxy on one machine, with both recording every exchange to disk. Medians of three runs of five seconds, the two alternating; for mitmproxy of six. Burp Suite and Caido are missing because neither can be measured fairly without an account or a license.

| Requests per second | Kage 4.2.0 | Kage 4.1.3 | mitmproxy 12.3.2 | 4.2.0 against mitmproxy |
| --- | --- | --- | --- | --- |
| 1 KiB JSON, 1 connection | 4,930 | 4,868 | 1,025 | 4.8× |
| 1 KiB JSON, 64 connections | 8,785 | 6,145 | 1,553 | 5.7× |
| 1 MiB body, 1 connection | 390 | 391 | 273 | 1.4× |
| 1 MiB body, 64 connections | 942 | 1,050 | 323 | 2.9× |
| 1 MiB, every body different, 1 connection | 387 | 367 | 273 | 1.4× |
| 1 MiB, every body different, 64 connections | 818 | 936 | 320 | 2.6× |
| HTTP/2, 1 KiB JSON, 1 connection | 4,318 | 4,051 | 839 | 5.1× |
| HTTP/2, 1 KiB JSON, 64 connections | 8,146 | 5,769 | 1,226 | 6.6× |

| Latency, median / 99th percentile | Kage 4.2.0 | Kage 4.1.3 | mitmproxy 12.3.2 |
| --- | --- | --- | --- |
| 1 KiB JSON, 1 connection | 0.20 / 0.33 ms | 0.20 / 0.33 ms | 0.97 / 1.28 ms |
| 1 KiB JSON, 64 connections | 3.9 / 31 ms | 4.7 / 38 ms | 39.4 / 60 ms |
| 1 MiB body, 1 connection | 2.58 / 3.05 ms | 2.58 / 3.62 ms | 3.60 / 4.12 ms |
| 1 MiB body, 64 connections | 62.8 / 151 ms | 57.4 / 129 ms | 189.8 / 379 ms |
| 1 MiB, every body different, 1 connection | 2.53 / 3.39 ms | 2.75 / 3.79 ms | 3.60 / 4.15 ms |
| 1 MiB, every body different, 64 connections | 73.1 / 176 ms | 60.0 / 278 ms | 191.4 / 386 ms |
| HTTP/2, 1 KiB JSON, 1 connection | 0.22 / 0.39 ms | 0.24 / 0.38 ms | 1.17 / 1.47 ms |
| HTTP/2, 1 KiB JSON, 64 connections | 4.5 / 32 ms | 5.5 / 39 ms | 49.7 / 73 ms |

| After 50,000 recorded requests | Kage 4.2.0 | Kage 4.1.3 | mitmproxy 12.3.2 |
| --- | --- | --- | --- |
| Requests per second while recording them | 8,103 | 5,620 | 1,613 |
| Memory | 176 MiB | 176 MiB | 135 MiB |
| Disk, with Kage's search index | 202 MiB | 190 MiB | 172 MiB |
| List the newest 20 (`kage ls`) | 16 ms | 14 ms | reads the whole file: 16.7 s |
| Find one body by a unique text (`kage search`) | 115 ms | 373 ms | reads the whole file: 16.7 s |
| Start until the first answer | 195 ms | 319 ms | 368 ms |

What these numbers say:

- Kage answers 5 to 7 times as many small requests as mitmproxy, and 1.4 to 2.9 times as many 1 MiB bodies.
- mitmproxy needs less memory and less disk: it writes one file and keeps no search index.
- Kage 4.1.3 looks faster than 4.2.0 with 1 MiB bodies at 64 connections because it put work off: its queue in front of the disk had no limit in bytes. In a separate run it grew to 4.1 GB there, and stopping it after five seconds lost about 600 of 4,700 exchanges. 4.2.0 holds at most 256 MiB in that queue, used 0.3 to 0.7 GB and lost none. Over 20 seconds it is also the faster one (947 against 843, and 806 against 558 requests per second; one run each).

## Hardware and versions

- Machine: Apple M1, 8 cores, 8.0 GiB RAM (a Mac with other work: about 3 of 8 cores were busy during all runs)
- OS: macOS 27.2.1 (Build 26B131, `arm64`)
- Load generator: `oha 1.17.0` (`--no-tui --output-format json`)
- Target compiler: `go version go1.27.5 darwin/arm64`
- mitmproxy: `Mitmproxy: 12.3.2` (Python 3.13.18, OpenSSL 4.0.3) via `uvx --python 3.13 --from mitmproxy mitmdump`
- Kage 4.1.3: the Homebrew release
- Kage 4.2.0: a release build of the code of that version

Note on Python 3.14t: passing `--python 3.13` to `uvx` avoids free-threaded Python 3.14t environments where `aioquic==1.9.3` fails to build (`py_limited_api='cp310'` is unsupported with `Py_GIL_DISABLED`) and pulls prebuilt `mitmproxy 12.3.2` wheels.

## Method

All measurements are driven by [`scripts/bench-proxy.py`](../../scripts/bench-proxy.py), a single-file PEP 723 script using Python's standard library only.

- **Target server:** A local multi-core Go `net/http` HTTPS server compiled into a temporary directory by the harness. It negotiates `h2` and `http/1.1` over TLS (verified directly with `curl --http2` and `oha --debug --http2`) and serves three endpoints with `Cache-Control: no-store`:
  - `/1k`: exact 1,024-byte `application/json` with a monotonic counter and unique searchable token (`kage-bench-tok-NNNNNNNNNN`).
  - `/1m`: exact 1,048,576-byte deterministic incompressible `application/octet-stream` repeated across requests.
  - `/1m-unique`: exact 1,048,576-byte incompressible `application/octet-stream` with an 8-byte monotonic counter stamped at offset 0 (pooled buffers, distinct SHA-256 per response).
- **Direct baseline:** The target is measured without a proxy first to confirm it is several times faster than either proxy and not the bottleneck.
- **TLS parity:** OpenSSL generates a throwaway test CA and leaf certificate (`basicConstraints=CA:FALSE`, `extendedKeyUsage=serverAuth`, `subjectAltName=IP:127.0.0.1,DNS:localhost`). Kage defaults to `net.verify_upstream = false` while mitmproxy defaults to `ssl_insecure = false`; for parity, the harness enables upstream verification against the same test CA on both (`[net] verify_upstream = true` + `ca_certs` in `kage.toml`, and `--set ssl_insecure=false --set ssl_verify_upstream_trusted_ca=...` for `mitmdump`).
- **Isolation:** Each run uses fresh throwaway directories (`KAGE_DATA`, `XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_RUNTIME_DIR`, or mitmproxy `confdir` and `-w` flow file) and ephemeral loopback ports. Every spawned process is stopped by PID in cleanup.
- **Recording on both:** Kage records every exchange to SQLite/blob storage and indexes text in the background. `mitmdump` runs with `-q --set flow_detail=0 -w flows.mitm` so stdout formatting is off and every completed flow is streamed to disk.
- **Throughput and latency:** 3 alternating rounds per case (round order flips: Kage/mitmproxy, mitmproxy/Kage, Kage/mitmproxy). Each run warms up first (100 requests at `c=1`, 200 at `c=64` for 1 KiB; 5 at `c=1`, 16 at `c=64` for 1 MiB) and then runs `oha -z 5s -w`. Errors other than `oha`'s deadline abort cause the run to fail.
- **HTTP/2:** `oha --http2` sends HTTP/2 inside the HTTP `CONNECT` TLS tunnel (`-c 64` opens 64 separate HTTP/2 connections with `-p 1`, not 64 multiplexed streams on one connection). Negotiation of `HTTP/2.0` is verified with both `curl --http2` and `oha --debug --http2` through both proxies.
- **Cold start:** Time from spawning the proxy process until a Python `http.client.HTTPSConnection` tunneled through the proxy receives HTTP 200 (1,024 bytes) from `/1k`. Measured both with a pre-existing CA directory (normal per-project startup) and with a fresh CA directory.
- **50,000-request history:** 50,000 unique `/1k` JSON exchanges sent at `c=64`. The harness records RSS of the proxy process tree right after load completes, on-disk size, and (for Kage) time for the first `kage search` (which flushes the writer queue and waits for the background FTS5 queue to drain), settled RSS after drain, and 3 timed runs each of `kage ls --limit 20`, `kage ls --scope all --limit 20`, `kage ls --no-count --limit 20`, `kage search` on a single unique token, and `kage search` on the common prefix `kage-bench-tok`. Because mitmproxy does not maintain a searchable index for `-w` files, the harness records the time for `mitmdump -n -q --set flow_detail=0 -r flows.mitm` as a sequential read-back reference point.
- **Machine load:** The one-minute load average was 7 to 14 in these runs, from the load generator, the target and the other work of the machine. It is the same for both sides, so the comparison holds; the absolute numbers are a lower bound.
- **Reporting:** Medians and min–max spreads across all runs.

## Differences between Kage and mitmproxy

For and against Kage, remaining after enabling recording and upstream TLS verification on both:

- **Storage and indexing (against Kage on write cost; for Kage on queryability):** Kage writes SQLite (`WAL`, `PRAGMA synchronous = NORMAL`) via a write-behind queue (`QUEUE_CAPACITY = 4096`, `QUEUE_BYTES = 256 MiB`, `MAX_BATCH = 128` rows per transaction), computes URL templates, stores timing metadata, enforces `0600`/`0700` file permissions, applies `<sensitive>` masking (DR-19), and feeds a background trigram FTS5 indexer (`MAX_BATCH = 64`, `MAX_BATCH_BYTES = 512 KiB`, `LINGER = 100 ms`). `mitmdump -w` appends serialized flows directly to one file with no database, no permissions hardening per blob, and no search index.
- **Deduplication and compression (for Kage on repeated bodies; against Kage on unique large incompressible bodies):** Kage stores bodies `<= 256 KiB` inline in SQLite and spills larger bodies to SHA-256 content-addressed zstd files under `_blobs/sha256/` with `blob_refs`. It also deduplicates FTS5 body text in `ex_fts_body` by SHA-256 and skips FTS indexing for binary bodies (`application/octet-stream`). On `/1m` (repeated), Kage writes the blob once while `mitmdump -w` writes every copy verbatim; on `/1m-unique` (distinct incompressible 1 MiB payloads), Kage pays SHA-256 plus zstd compression and file rename per response. On `/1k` (unique JSON), both proxies store every distinct body and Kage indexes every distinct body for trigram search.
- **Runtime architecture:** Kage is compiled Rust (`tokio`, `hyper`, `rusqlite`). mitmproxy pairs a Python 3.13 `asyncio` addon/HTTP layer with `mitmproxy-rs` (Rust TCP/TLS/QUIC plumbing) and OpenSSL 4.0.3.
- **Upstream TLS default:** Kage defaults to `net.verify_upstream = false`; mitmproxy defaults to `ssl_insecure = false`. Both were configured to verify against the test CA in this harness.
- **CLI cold invocation overhead:** `kage ls` and `kage search` talk over a Unix socket to the running `kaged`. `mitmdump` startup includes Python interpreter startup and module imports (compared to a direct `mitmdump` install, `uvx --python 3.13` adds only a few milliseconds).

## How to reproduce

Prerequisites: `uv`, `oha` (`brew install oha`), `go`, `openssl`, `curl`, and the built `kage`/`kaged` binaries.

```sh
uv run scripts/bench-proxy.py \
  --kage target/release/kage \
  --kaged target/release/kaged \
  --mitmdump "uvx --python 3.13 --from mitmproxy mitmdump" \
  --runs 3 \
  --duration 5 \
  --history-n 50000 \
  --json-out /tmp/kage-bench.json
```

To measure an installed release, for example from Homebrew:

```sh
uv run scripts/bench-proxy.py \
  --kage /opt/homebrew/bin/kage \
  --kaged /opt/homebrew/bin/kaged \
  --mitmdump "uvx --python 3.13 --from mitmproxy mitmdump" \
  --runs 3 \
  --duration 5 \
  --history-n 50000 \
  --json-out /tmp/kage-413-bench.json
```

## What the numbers do not say

- **No network latency or real TLS origins:** Everything runs over loopback on a single machine with one ECDSA P-256 leaf certificate. Real-world RTT, DNS, diverse hostnames (leaf-certificate signing per new SNI), and slow origins will compress throughput differences between proxies.
- **No intercept rules, rewrite rules, or Rhai tamper hooks:** Capture runs with default transparent recording only (DR-1). Enabling hooks, match/replace rules, or passive scan checks adds per-flow CPU and body-copy work.
- **No HTTP/3 or WebSockets/SSE:** Only HTTP/1.1 and HTTP/2 request/response exchanges are measured here; QUIC/HTTP/3, WebSocket frame relay, and SSE event capture are not covered.
- **No multiplexed HTTP/2 stream test (`-p > 1`):** `h2-1k-c64` opens 64 connections with 1 active stream per connection (`-c 64 -p 1`), not 64 concurrent streams over a single TCP connection.
- **No multi-hour soak or desktop UI:** RSS is measured right after 50,000 1 KiB JSON requests and after FTS drain. It does not measure `kage-desktop` memory or long-running fragmentation, nor 50,000 large (multi-MiB) responses.
- **No Burp Suite or Caido numbers:** Neither product is measured here because a fair comparison requires a licensed/authenticated installation.
