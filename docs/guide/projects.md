# Projects and sharing

## Data directories

Kage stores its SQLite index, blobs, vault, config (`kage.toml`), scope (`scope.toml`), links (`links.toml`), and daemon state (`_kaged/`) in a project data directory.

A project created in the desktop app lives in `<folder>/<name>/kage-data` (earlier desktop versions placed `_kaged/` and `_index/` directly in `<name>/`; Kage still recognizes both). Running `kage` inside `<folder>/<name>` or any subdirectory finds its `kage-data/` automatically.

Resolution order:

1. `--data PATH` (or `@NAME`, `@gui`)
2. `KAGE_DATA`
3. Nearest `kage-data/` (or directory holding `_kaged/` or `_index/`) walking up from the working directory to `$HOME`
4. A new `./kage-data`

## Sharing between the desktop app and the CLI

Both `kage-desktop` and `kaged` record opened projects in the user's project list (`projects/<key>.json`) and which project each running app displays (`front.<pid>.lock`; `@gui` is the app used last). Both attach to the same `kaged` daemon and project directory.

```sh
kage project ls                  # list projects opened by app or CLI (name, running, gui, proxy, data)
kage project show                # show which project this directory resolves to and why (never creates one)
kage project open                # open the desktop app on the resolved project
kage project open @NAME          # open a named project in the desktop app
kage project open /path/to/proj  # open by path
kage project serve @NAME         # start its kaged unless one runs, and print where it listens
kage project forget @NAME        # remove from the list; files remain on disk
```

Target a known project from any directory with `@NAME` or target the desktop app's active project with `@gui`:

```sh
kage --data @gui ls --status 5xx --fields id,m,url,s,len
kage --data @myapp map
```

## Projects on another machine

The desktop app can open a project whose `kaged` runs on another machine: choose **Connect to a remote daemon…** in the launcher, enter a host (a name from `~/.ssh/config`, `user@host` or `ssh://user@host:port`) and pick one of its projects or enter a folder there. The app uses the system's `ssh` with your configuration, so keys, jump hosts and host aliases work as in a terminal.

It needs:

- a login that asks nothing: a key in `ssh-agent` or one without a passphrase. The app cannot answer a prompt.
- the host key known: run `ssh HOST` once in a terminal and compare the fingerprint. The app never accepts an unknown or changed key.
- Kage of the same version on that machine, in `PATH`, `~/.local/bin`, `/opt/homebrew/bin` or `/usr/local/bin`; otherwise enter the path of `kage` there.
- an ssh server that forwards Unix sockets (`AllowStreamLocalForwarding yes`, the default of OpenSSH).

| What | Where |
| --- | --- |
| `kaged`, its proxy, captured traffic, scans and jobs | the other machine |
| Browsers opened by Kage | the other machine, headless |
| Files you import | copied to the project there |
| Exports | saved on this computer |
| Repeater tabs, Intruder attacks, Decoder recipes | this computer |

When the connection drops, the app connects again by itself; `kaged` and its jobs keep running meanwhile. Closing the project ends the connection, not the daemon. Stop and Restart act on the daemon of the other machine.

The second way is a control port: start `kaged --control-tcp 127.0.0.1:PORT` there, tunnel it (`ssh -L PORT:127.0.0.1:PORT host`), and enter the address and the token from `<data>/_kaged/control.token`. A control port carries no files, so imports and exports need the ssh way. The app can stop such a daemon but not start it.

The launcher lists remote projects you have opened. `@gui` and `kage project ls` describe only the machine they run on, so a remote project appears in the list of its own machine.

## Packs and backups

Export and import portable `.kpack` archives (secrets are encrypted with `age` when a passphrase is supplied):

```sh
kage pack export out.kpack --hosts example.com --issues --accounts alice
kage pack export out.kpack --accounts alice --include-secrets --passphrase @pass.txt
kage pack import out.kpack
kage pack backup                 # writes <project>/backups/kage-<unix>.kpack
```

Configure automatic backups with `backup.keep` and `backup.interval_min`.

## Cross-project links

Attach another project read-only through its own `kaged`:

```sh
kage link add ../projB --as b
kage --project b ls
kage show kage://@b/ex/ID
kage account share alice --to b
```

## Environments, snippets, hosted files, and config

```sh
# Environments: expand {{env:base}} or {{env:staging/base}} in sends
kage environment set staging base https://stg.example.com
kage environment use staging

# Rhai snippets (kinds: exec, job, check, hook); shown in the desktop Scripts tab
kage snippet save check-auth @check.rhai --kind check
kage snippet ls --kind check

# Hosted UTF-8 text files inside <data>/files/
kage file put users.txt @users.txt
kage file ls

# Settings: project layer (default) or global across all projects
kage config show
kage config set pacer.rps 5
kage config set oast.poll_secs 9 --layer global
kage config unset pacer.rps
```

## Daemon management

```sh
kage daemon status
kage daemon ls
kage daemon stop
```

## Host file confinement

Files named by users or agents (`map_local`, `issue report --out`, Intruder `file:` payloads, descriptor sets, wordlists, HAR/spec/pack files, custom checks, captcha/QR images, CA and client-cert files, SATO exports) must be regular files inside the project root (the parent of `kage-data/`, or the data directory itself when not named `kage-data`), opened with `O_NOFOLLOW` and bounded reads. Kage internals (`_*`, `kage.toml`, `scope.toml`, `links.toml`, `scan/`), the user kage directory, and the user CA directory are always refused (DR-3 in `../decisions.md`).
