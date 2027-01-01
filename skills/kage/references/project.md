# Project: scope, settings, events, sharing, remote

Contents: 1. Commands · 2. Events as notifications (omp) · 3. Remote daemon, MCP, other projects

## 1. Commands
| Task | Command |
|---|---|
| projects | `kage project ls` (lists every project `kaged` has served), `kage project open` (opens a project), `kage project serve [PATH\|@NAME] [--create]` (starts its `kaged` unless one runs, prints the socket), `--data @gui` (works in the project the desktop app shows) |
| scope | `kage scope add '*.t.com'`, `kage scope add https://t.com/logout --exclude`, `kage scope check URL`; `kage scope enforce true` refuses sends outside the scope and to private/metadata addresses (exit 4, code scope_blocked) |
| safety | `kage --idempotency-key K …` (retry-safe sends/mutations), `kage session set budget.requests=N` (counts children too, survives restarts), `kage audit ls [--fn http.] [--errors]` |
| settings | `kage config show`, `kage config set pacer.rps 5` (sends/host/s; this project), `kage config set oast.poll_secs 9 --layer global` (every project; a project value replaces it per key), `kage config set oast.server https://oast.example.com` + `kage config set oast.domains '["oast-a.example.com","oast-b.example.com"]'` (several payload domains of one server) + `kage config set oast.id_length 10` / `oast.nonce_length 8` (the server's `-cidl`/`-cidn`; leave both unset/0 to measure a self-hosted server once) + `kage config set oast.allow_public true` (needed for a known public server or domain), `kage config unset KEY [--layer global]`, `kage config set proxy.listen 127.0.0.1:8081` (on kaged restart), `kage config set proxy.capture false` (proxied traffic still flows, nothing recorded; tool traffic is), `kage config set scan.passive false` (pause live passive scan; queued traffic is scanned on resume), `kage config set scan.passive_scope in` (passive-scan only in-scope traffic) |
| environments | `kage environment set staging base https://stg.example.com`, `kage environment use staging` (`use ""` for none); `{{env:base}}` (active environment) or `{{env:staging/base}}` in any sent request; `kage environment ls`, `unset ENV NAME`, `rm ENV` |
| snippets | `kage snippet save NAME @file.rhai --kind check` (kinds exec, job, check, hook; same name replaces), `kage snippet ls [--kind job]`, `kage snippet get NAME`, `kage snippet rm NAME`; the desktop Scripts tab runs them (Exec, Jobs, scan checks) |
| hosted files | `kage file put users.txt @users.txt` (UTF-8 text in `<data>/files/`), `kage file ls` (absolute `path`), `kage file get users.txt [--offset N --limit N]`, `kage file rm NAME`; then `kage job start intruder … --sets file:<path from kage file ls>` |
| sharing | `kage pack export x.kpack --hosts H --issues --accounts alice [--include-secrets --passphrase @f]`, `kage pack import x.kpack`, `kage pack backup` → `<project>/backups/kage-<unix>.kpack` (keeps the newest `backup.keep`; `backup.interval_min` runs it on a timer) |
| events | `kage watch --lines` (§2) |

## 2. Events as notifications (omp)
```
bash name="kage-watch" command="kage watch --lines" ready={log:"^KAGE-READY"}
     notify="^KAGE-EVENT (held|tap|oast|mail|job-progress|job-done|issue|captcha|passkey|scope-hidden) "
```

Each persisted line ends in `seq=N`; `kage watch --since N` resumes after a restart.

## 3. Remote daemon, MCP, other projects
Remote daemon: `kage --remote 127.0.0.1:PORT --token-file <data>/_kaged/control.token VERB`
(or `KAGE_REMOTE`, `KAGE_REMOTE_TOKEN`) talks to `kaged --control-tcp 127.0.0.1:PORT`; from
another host tunnel it with `ssh -L PORT:127.0.0.1:PORT host`. Local-only verbs (`proxy`, `run`,
`ca`, `env`, `link`, `project`, `daemon ls|stop`, `--project`) refuse it.

- **MCP**: `kage mcp` exposes typed tools (`--tools lean\|core\|all\|history,http`; default `lean` = generic six + core traffic, send, job, issue, scope and OAST tools; compact JSON, plain text for `{"text":…}`), `kage://issues`, `kage://ex/{id}`
  resources, watch events as log notifications, and asks the user before sends (`--approve`).
  Everything else goes through `call {"func":"issue.report","args":{…}}`; `daemon.status` names the data directory for
  `eval "$(kage --data DIR env)"` in a shell, so that its tools are recorded in the same project.
- **Other projects**: `kage link add ../projB --as b`, then `kage --project b ls` or
  `kage show kage://@b/ex/ID` (read-only); copy with `kage pack` or `kage account share A --to b`.
