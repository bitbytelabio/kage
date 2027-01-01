# Testing and APIs

All sending commands and jobs go through `kaged` with scope enforcement (when enabled), `pacer.rps` rate limits, session budgets, and the audit log.

## Intruder

Run Turbo Intruder-style Rhai scripts (HTTP/1.1, HTTP/2, HTTP/3, and gated single-packet requests) or marker attacks (`sniper`, `battering_ram`, `pitchfork`, `cluster_bomb`). Pass `--wait SECONDS` (0–55) on `kage job start` to wait for completion and return top anomalies in one call:

```sh
kage job start intruder --from ID --marker VALUE --payloads @list.txt --wait 50
kage job start intruder --from ID --markers '["alice","hunter2"]' --attack cluster_bomb \
  --sets '[["alice","admin"], "file:pw.txt"]' --process '["encode:url"]' --extract '["token=(\\w+)"]'
kage job start intruder --from ID --example race-single-packet-attack
kage job rows N --sort anomaly --limit 20
kage intruder wordlists             # bundled lists, used as --sets '["wordlist:NAME"]'
kage intruder examples
kage intruder check 'SCRIPT'
```

Supported payload generators include `num`, `date`, `chars`, `null`, `list`, `file`, `wordlist:NAME`, `url:LIST[:TAG[:ATTACKER[:ALLOWED]]]`, and `xss:CATEGORY[:BROWSER[:INTERACTION]]`. Useful flags: `--process`, `--set-process`, `--follow-redirects on_site|in_scope|always`, `--max-redirects N`, `--retries N`, `--grep RE`, `--extract RE`, and `--fingerprint source|profile:<id>`.

Fuzz WebSocket frames with `kage job start ws_intruder --url U --message '{"q":"x"}' --marker x --payloads @p.txt`.

## Sequencer

Analyze session-token randomness (per-position entropy, per-bit effective entropy, and FIPS 140-2 tests):

```sh
kage job start sequencer --from 1796880000-0000002a --cookie SESSIONID --count 1000
kage seq analyze --job N
kage seq analyze --host app.example.com --cookie SESSIONID
kage seq analyze --tokens @tokens.txt
```

## Crawl, active scan, and reports

Crawl links, forms, scripts, `robots.txt`, and sitemaps (or a live browser DOM with `--browser PROFILE`):

```sh
kage job start crawl --url https://app.example.com/ --max-pages 500 --max-depth 5
```

Run the 52 built-in active checks (SQLi, reflected/stored/blind XSS, SSTI, path traversal, command injection, XXE, open redirect, SSRF, CRLF, JWT, CORS, cache poisoning, GraphQL, LDAP, NoSQLi, hidden files, and blind OAST cases) with CWE and remediation metadata, or add custom Rhai checks via `--checks dir/`:

```sh
kage job start scan --host app.example.com --builtin sqli,xss,ssrf --wait 50
kage job start scan --from ID --host app.example.com --strength medium
```

Export findings as SARIF, JSON, Markdown, HTML, or PDF (printed via a headless browser profile):

```sh
kage issue ls --severity medium
kage issue add "Reflected XSS" --severity high --exchange ID --cwe 79
kage issue set N --state confirmed
kage issue report --format sarif --out kage.sarif
kage issue report --format pdf --out report.pdf --browser PROFILE
```

A passive scanner also runs live over recorded traffic and files leads automatically.

## Authorization matrix

Replay requests across accounts or personas (`denied`, `same`, `public`, `differs`), either on demand or continuously against new traffic:

```sh
kage authz matrix --from ID1,ID2 --personas alice,bob
kage job start authz_live --personas alice,bob --host app.example.com
kage job cancel N
```

## OAST (Interactsh)

Kage includes a pure-Rust Interactsh v1 client for DNS, HTTP(S), mail, LDAP, FTP, and SMB hits, custom HTTP responses, hosted files, short names (`--short`), multiple payload domains (`oast.domains`), and server health checks (DR-2 in `../decisions.md`):

```sh
kage oast check
kage oast new --label xxe --status 302 --header 'Location: http://169.254.169.254/latest/meta-data/'
kage oast upload --name x.dtd --text '<!ENTITY % x SYSTEM "http://PROBE/">'
kage oast poll --wait 30
kage oast ls
kage oast get HIT_ID
```

Use `{{oast}}` (or `{{oast:rule}}`) in any sent request. The public ProjectDiscovery pool requires `kage config set oast.allow_public true`; a configured `oast.server` is used exclusively with no fallback. Set `oast.id_length` and `oast.nonce_length` if needed, or leave both at `0` so Kage measures a self-hosted server once.

## gRPC

List, describe, and call gRPC, gRPC-Web, and Connect services through reflection, a descriptor set inside the project, or schema-less protobuf:

```sh
kage grpc ls https://api.example.com
kage grpc describe acme.v1.Orders/GetOrder --endpoint https://api.example.com
kage grpc call https://api.example.com acme.v1.Orders/GetOrder --message '{"orderId": "2"}'
kage grpc call https://api.example.com acme.v1.Orders/GetOrder --wire grpc-web --raw --message '{"1": "2"}'
kage grpc decode --base64 AAAAAAQKAmhp --descriptor-set api.pb --message-type acme.v1.Order
```

## GraphQL

Introspect (with bypass variants; `--import` adds every operation to history), fingerprint the engine, or recover schema fields from validation suggestions (only invalid documents are sent, so no resolver executes):

```sh
kage graphql introspect https://api.example.com/graphql --import
kage graphql fingerprint https://api.example.com/graphql
kage graphql recover https://api.example.com/graphql --wordlist words.txt
```

Traffic from `kage grpc` and `kage graphql` is recorded with origin `api`, scoped, paced, and budgeted.

## Accounts, personas, browser profiles, mail, passkeys, and captcha

Test accounts keep roles, masked secrets, HOTP/TOTP/Steam OTP, recovery codes, and ES256 software passkeys. Browser profiles launch ShardX anti-detect Chrome through the capture proxy with a WebAuthn authenticator synced to the vault. The browser is downloaded on first use; with `scope.enforce` on, run `kage browser engine install` before turning it on.

```sh
kage account new alice --gen-password 24 --mailbox new --profile new
kage browser open alice https://app.example.com --headed
kage browser start alice --headed --restart   # switches window mode; session-only cookies are lost
kage browser set alice --headed               # persists the profile's default window mode
kage browser ls                               # headless = saved setting; window = running mode
```

See [../../skills/kage/references/identity.md](../../skills/kage/references/identity.md) for personas, login macros, mail (`fumi` or Interactsh SMTP), passkey negative testing, 2Captcha solving, and SATO imports.
