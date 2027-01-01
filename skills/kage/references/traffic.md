# Traffic: read, filter, annotate, move

Contents: 1. Views · 2. Query language · 3. Import and export

## 1. Views
| Task | Command |
|---|---|
| list / page | `kage ls --host H --status 2xx --since 10m --limit 20 [--cursor C] [--fields id,m,url,s,len]` (CLI omits `proto`/`ip` by default); `kage ls --q 'host:t.com status:5xx -ext:js' [--hl red] [--note TEXT]` (§2) |
| view | `kage show ID [--part resp] [--grep RE -C 2] [--range 2048:] [--reveal] [--original\|--edited] [--json]` (`--json` wraps output in `{"text":…}`) |
| edited traffic | every view shows the request the server got and the response it gave. A row with `edited` or `dropped` (req, resp) was changed or stopped on the way by Intercept, a rule or a hook: `kage show ID` says by whom, `--original` shows the request as the client sent it, `--edited` the response as the client got it, `kage history edits ID` lists the editors. `<sensitive>` stands for what a sensitive rule wrote: it was sent, not stored; `kage send ID --hooks` has the rule write it again, without it the client's own value goes out; raw sends, scans and Intruder jobs carry the rule's value where the placeholder stands, but only to the origin the rule sends it to (elsewhere the client's); replies, rows and logs show `<sensitive>`. `kage://ex/ID?version=original` names that version wherever an exchange id goes: `kage send`, `kage diff ID 'kage://ex/ID?version=original' --side req --text-diff line`, `kage export snippet`, `kage job start` |
| history | `kage history annotate ID --hl red --note 'idor?'`, `kage history rm --hosts ads.example.com`, `kage history rm --all`, `kage history rm --ids ID1,ID2`, `kage history get ID`; `kage history query ID1,ID2 'resp:"token"'` says which of those ids match |
| search | `kage search TEXT [--in resp] [--fields id,m,url,s,len]` |
| map | `kage map --host H` |
| organizer | `kage organizer add ID --collection N --note … --color red --tags idor,auth`, `kage organizer set ITEM --status done --color "" --tags a,b` (only the fields passed change; `--color ""` clears), `kage organizer ls --status new`, `kage organizer collection_add NAME`, `kage organizer collection_set ID NAME` (rename), `kage organizer collection_rm ID` |

- **Recon**: `kage ls --since 30m`, `kage map`, `kage search "api_key"`; `scope-hidden` events
  name new hosts.

## 2. Query language
Query language (`kage ls --q`, `history.query`, the desktop filters): bare words match URL,
method, MIME type, tag, note and tool; keys `host:` `method:` `status:4xx,500,>=400` `ext:` `mime:`
`class:json` `tag:` (`tag:^x`: how it starts) `tool:` `path:` `url:` `query:` `len:>1000` `id:` `parent:` `params:yes`
`edited:yes|req|resp` `dropped:yes|req|resp` `original:text` (the request before it was edited) `proto:2` `ip:10.0.` `tls:yes` `hl:red|any|none` `note:text|any|none`, and over heads and bodies `req:` `resp:`
`body:` `header:` `reqbody:` `respbody:` `reqheader:` `respheader:` `any:` (a value or
`/regex/`, with the flags `i`, `s`, `m` as in `/a.b/s`; any case matches either way). Combine with a space or `AND`, `OR`, `NOT` or `-term`, and `( )`; quote values with
spaces or parentheses; commas OR values (`method:GET,POST`), `key:!value` excludes one. Bare words never read heads or
bodies: write `any:word`. Quote text with a colon (`"a:b"`); an unknown key is an error.

## 3. Import and export
| Task | Command |
|---|---|
| import / export | `kage import spec api.yaml\|schema.graphql\|svc.wsdl --base-url U`, `kage import har f.har`, `kage import burp items.xml`, `kage import mitm flows.dump`, `kage export har out.har --host H`, `kage export snippet ID --format curl\|python\|http` |
