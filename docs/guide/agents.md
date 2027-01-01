# Agent CLI and MCP

Every `kage` verb maps to a registry function on `kaged` (`kage call FUNC '{json}'`, `kage <group> --help`). For the compact agent playbook installed by `kage skill install`, see [../../skills/kage/SKILL.md](../../skills/kage/SKILL.md).

## Output contract and exit codes

When stdout is not a terminal (or `--json` is passed), `kage` prints JSON or NDJSON. Pass `--text` for human-readable output.

- Paged commands (`kage ls`, `kage search`, `kage project ls`, etc.) emit one JSON object per row followed by `{"meta": {"total", "hidden", "scope", "next", ...}}`. Pass `--fields a,b` to keep only named keys on `ls` and `search`.
- Handles work everywhere a bare id does: `kage://{ex,job,oast,mail,acct,iss,profile,s,out}/<id>`.
- Target data returned by `show`, `send --show`, and MCP reads is fenced inside `<<<kage:untrusted …>>>` markers.
- Errors print `kage: error[code]: msg (hint: …)` on stderr (and JSON on stdout when `--json` is passed; `--json` wraps `show` and `ref` as `{"text": ...}` and `exec` prints as `{"print": ...}`).
- Vault values and secrets print masked across agent views; `account reveal` is audited.

| Exit code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime error |
| `2` | Usage error |
| `3` | Not found |
| `4` | Daemon unavailable or request refused (e.g., `scope_blocked`) |
| `5` | Still running (wait again; not a failure) |
| `6` | Script error |
| `7` | Budget exceeded |
| `8` | Cancelled |
| `9` | Vault sealed |

## Quick setup and skill installation

Install the bundled skill (`SKILL.md`, references, and generated `api.md`):

```sh
kage skill install --target claude   # ~/.claude/skills/kage
kage skill install --target omp      # ~/.omp/agent/skills/kage (default)
kage skill install --target agents   # ~/.agents/skills/kage
kage skill install --dir /path/to/skills
```

Configure a shell session (starts `kaged` on demand, exports `KAGE_DATA`, `KAGE_SESSION`, proxy variables with the session tag, and CA bundles for curl, Python, and Node):

```sh
eval "$(kage env)"
kage ref "send as persona"           # search the API; --dump prints all of it
```

## `exec`, jobs, and events

Run Rhai directly against the domain API (variables and functions persist per session; results above 16 KiB spill to `kage://out/<n>`):

```sh
kage exec -e 'history.ls(#{host: "t.com", limit: 5}).items'
```

Default `exec` budgets are 1M ops and 30 s (`--max-ops`, `--timeout` up to 120 s; exit `7` when exceeded). Long tasks run as background jobs:

```sh
kage job start intruder --from ID --marker VALUE --payloads @ids.txt --wait 50
kage job wait 1
kage job rows 1 --sort anomaly --limit 20
kage job cancel 1
```

Stream events as `KAGE-EVENT <kind> ... seq=N` lines (resumable with `--since N`):

```sh
kage watch --lines
```

Event kinds include `held`, `tap`, `oast`, `mail`, `job-progress`, `job-done`, `issue`, `captcha`, `passkey`, and `scope-hidden`.

## Scope, budgets, retries, and audit

```sh
kage scope add '*.example.com'
kage scope add https://example.com/logout --exclude
kage scope enforce true                    # refuse agent sends outside scope or to private IPs (exit 4)
kage session set budget.requests=200       # counts child sessions; persists across restarts
kage --idempotency-key retry-7 send ID     # repeated call within 24 h returns the first result
kage audit ls --fn http.                   # inspect who sent or changed what
```

`scope.enforce` governs agent-originated egress (`http.send`, jobs, `grpc.*`, `graphql.*`, `browser.open`, crawl, `icpt.fwd`, `rewrite.add`, `ws.send`). It judges only where a request goes: the host and port, the addresses the host resolves to, and excluded paths. It never refuses a request for its bytes, so request smuggling, malformed framing, and a spoofed `Host` pass to an in-scope server. Without an include rule, it refuses every such send. The capture proxy remains transparent so operator browsing is not blocked (DR-1 in `../decisions.md`).

Declarative CI plans run from YAML with `kage plan` (exit `0` ok, `1` findings at/above `fail_on` or failed job, `2` bad plan, `4` daemon/refused, `8` deadline).

## MCP server (`kage mcp`)

`kage mcp` serves the same API over stdio (MCP 2026-07-28 and 2025 revisions), exposing:

- Generic tools: `session_open`, `session_list`, `session_close`, `exec`, `ref`, `call`.
- Typed tools selected by `--tools` (`KAGE_MCP_TOOLS`):
  - `lean` (default): `history_ls`, `history_show`, `history_search`, `http_send`, `job_start`, `job_wait`, `job_rows`, `job_cancel`, `issue_add`, `issue_ls`, `scope_check`, `scope_add`, `oast_new`, `oast_poll`.
  - `core`: namespaces `history`, `http`, `issue`, `job`, `scan`, `scope`, `oast`, `export`, `import`, `audit`, `ws`, `icpt`, `diff`, `codec`, `rewrite`, `hook`, `persona`, `out`.
  - `all`, `none`, or comma-separated namespaces (e.g., `history,http`).
- Approval prompts via MCP elicitation (`--approve` / `KAGE_MCP_APPROVE`): `auto` (default: sends when client supports prompts), `sends`, `mutates`, or `none`.
- Subscribable `kage://` resources (`kage://events`, `kage://issues`, `kage://jobs`, `kage://map`, `kage://session`, `kage://ex/{id}`, `kage://iss/{id}`, `kage://job/{id}`, `kage://out/{id}`).
- Watch events forwarded as log notifications (disable with `--no-events`).
- MCP tasks for `job_start`, `job_restart`, and `job_resume` when the client supports them.

```sh
kage mcp --tools lean --approve auto
```

## Remote daemon

`kaged --control-tcp 127.0.0.1:PORT` serves the control API as gRPC and gRPC-Web with a bearer token written to `<data>/_kaged/control.token`:

```sh
kage --remote 127.0.0.1:PORT --token-file <data>/_kaged/control.token ls
```

From another host, tunnel over SSH (`ssh -L PORT:127.0.0.1:PORT host`). Local-only commands (`proxy`, `run`, `ca`, `fp`, `env`, `link`, `project`, `daemon ls|stop`, `--project`) refuse `--remote`.

`kage project serve` starts a project's `kaged` unless one runs and prints where it listens (`name`, `data`, `socket`, `pid`, `version`, `protocol`, `proxy`):

```sh
kage project serve                       # the resolved project
kage project serve @NAME                 # or PATH, ~/PATH, @gui
kage project serve ~/work/acme --create  # create a project there when there is none
```

The desktop app runs it over ssh to open a project of another machine, and can also connect to a control port; see [Projects on another machine](projects.md#projects-on-another-machine) (DR-12 in `../decisions.md`).
