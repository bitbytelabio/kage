# Traffic and rewriting

## History and search

`kage ls` prints NDJSON rows followed by a `{"meta": {"total", "hidden", "hidden_hosts", "scope", "next"}}` line. Pass `meta.next` back as `--cursor`. By default, `kage ls` hides out-of-scope exchanges and omits `proto` and `ip`; pass `--fields` to select exact row keys:

```sh
kage ls
kage ls --host example.com --method GET --status 2xx --limit 20
kage ls --host example.com --fields id,m,url,s,len
kage ls --q 'host:example.com status:5xx -ext:js'
kage ls --scope all --since 10m
kage search "token" --in resp --fields id,m,url,s,snip
kage map --host example.com
```

Inspect a single exchange, manage history, or annotate rows:

```sh
kage show 1796880000-0000002a --part resp --grep token -C 2
kage show 1796880000-0000002a --range 2048: --json   # wraps output in {"text": ...}
kage show 1796880000-0000002a --original              # request as the client sent it
kage show 1796880000-0000002a --edited                # response as the client received it
kage history edits 1796880000-0000002a
kage history annotate 1796880000-0000002a --hl red --note 'idor?'
kage history query ID1,ID2 'resp:"token"'
kage history rm --ids 1796880000-0000002a,1796880000-0000002b
kage history rm --hosts ads.example.com
```

### Query language (`--q`)

Bare words match URL, method, MIME type, tag, note, and tool. Bare words do not scan headers or bodies; use `any:word` for that.

- **Metadata keys:** `host:`, `method:`, `status:4xx,500,>=400`, `ext:`, `mime:`, `class:json`, `tag:` (`tag:^x` matches prefix), `tool:`, `path:`, `url:`, `query:`, `len:>1000`, `id:`, `parent:`, `params:yes`, `edited:yes|req|resp`, `dropped:yes|req|resp`, `original:text`, `proto:2`, `ip:10.0.`, `tls:yes`, `hl:red|any|none`, `note:text|any|none`.
- **Head/body keys:** `req:`, `resp:`, `body:`, `header:`, `reqbody:`, `respbody:`, `reqheader:`, `respheader:`, `any:` (literal text or `/regex/` with `i`, `s`, `m` flags).
- **Operators:** space or `AND`, `OR`, `NOT` or `-term`, `( )`, comma OR lists (`method:GET,POST`), and `key:!value` exclusion. Quote text containing spaces, parentheses, or colons.

### Wire vs original and `<sensitive>` masking

By default, every view, export, replay, and scan reads the wire exchange: the request the server received and the response it returned (DR-19 in `../decisions.md`). When Intercept, a rewrite rule, or a hook modifies a side, the other version is stored alongside it.

Values written by sensitive rules are sent on the wire and never stored: `<sensitive>` replaces them in every version, index, export, trace, replay reply, and log. When replaying or fuzzing from such an exchange, `<sensitive>` placeholders are filled back in only for the origin the rule targets (and `put_back` lists the restored fields).

## Replay and request groups

`kage send` replays a request (Repeater) with optional edits, persona credentials, response diff, and inline fenced response preview (`--show BYTES`, 1–65536):

```sh
kage send 1796880000-0000002a --set-header 'X-Test: 1' --diff 1796880000-0000002a --show 2048
kage send 1796880000-0000002a --path /api/users/2 --persona alice --follow-redirects in_scope
kage send --raw @req.txt --url https://app.example.com --mode raw --http 2
kage send 1796880000-0000002a --fingerprint profile:chrome-windows
kage diff ID1 ID2
```

Send 2–50 requests together with `sequence`, `parallel`, or `single_packet` (HTTP/2 or HTTP/3 last frames released in one packet for race-condition testing):

```sh
kage http send_group '[{"from":"1796880000-0000002a"},{"from":"1796880000-0000002b"}]' --mode single_packet
kage http profiles
```

## Import and export

Every history filter applies to `kage export har`. API descriptions import as request-only exchanges ready for Repeater, Intruder, and scans:

```sh
# HAR 1.2, Burp XML, mitmproxy flow dump
kage export har example.har --host example.com --status 2xx
kage import har traffic.har
kage import burp items.xml
kage import mitm flows.dump

# OpenAPI 3, Swagger 2, Postman v2.1, GraphQL (SDL or introspection), WSDL
kage import spec openapi.yaml --base-url https://api.example.com
kage import spec schema.graphql --base-url https://example.com/graphql
kage import spec service.wsdl

# Request snippets (curl, python, http)
kage export snippet 1796880000-0000002a --format python
```

`kage export snippet` keeps live credentials present in the exchange; strip them before sharing.

## Live traffic control

Intercept holds requests, responses, and WebSocket messages narrowed by host, method, URL, or Rhai filter expressions:

```sh
kage icpt on --websocket --filter 'f.method == "POST" && f.path.starts_with("/api/")'
kage icpt ls
kage icpt fwd N --body @edited.json
kage icpt drop N
```

Match/replace rewrite rules, Rhai tamper hooks, and live taps apply to every proxied flow (and `send --hooks`):

```sh
kage rewrite add --name no-csp --phase response --del-header Content-Security-Policy
kage rewrite test ID --id N
kage rewrite trace ID

kage hook add --name sign --phase request --source @sign.rhai
kage hook test ID --id N
kage tap add 'f.status >= 500 || f.resp_body.contains("Traceback")' --name errors
```

Rhai filter fields: `f.method`, `f.host`, `f.path`, `f.query`, `f.url`, `f.status`, `f.req_headers`, `f.resp_headers`, `f.req_body`, `f.resp_body`, `f.ws_text`, `f.phase`, `f.tag`, and `f.origin`.

For out-of-process signing or crypto helpers (such as a Frida bridge), start `kage proxy` or `kaged` with `--hook-rpc unix://$HOME/.frida-bridge.sock` (DR-5 in `../decisions.md`). Only live tamper hooks can call `local_rpc("sign", #{body: req.body_text})`; calls are bounded by `--hook-rpc-timeout` (1–10 s, default 2 s) and capped at 32 concurrent calls.

## WebSockets

```sh
kage ws ls --live
kage ws open wss://app.example.com/ws --from HANDSHAKE_ID
kage ws send WS_ID '{"op":"sub"}' --wait 2000
kage ws messages WS_ID
kage ws close WS_ID
```

Pass `--hooks` to `ws open` to run rewrite rules and hooks on frames, or use `icpt on --websocket` to hold proxied frames interactively.

## Organizer, decoder, and comparer

```sh
kage organizer add ID --collection 1 --note 'check auth' --color red --tags idor,auth
kage organizer ls --status new
kage codec decode TEXT
kage codec bake TEXT '["base64_encode","url_encode"]'
kage codec unbake TEXT RECIPE
kage codec ops
kage compare text A B --unit word --ignore-ws
```
