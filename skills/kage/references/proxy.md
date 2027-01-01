# Proxy: capture, CA, listeners, live edits

Contents: 1. Pick how to capture · 2. CA trust · 3. Nothing shows up · 4. Listeners and network · 5. Change live traffic

## 1. Pick how to capture
The proxy address is in `$HTTP_PROXY` after `eval "$(kage env)"` (`http://k:<tag>@127.0.0.1:PORT`). The password is
only the source tag of the recorded rows, so a client without credentials works too. The port is kept across restarts;
fix it with `kage config set proxy.listen 127.0.0.1:8080` (applies when kaged restarts).

| Client | Capture with |
|---|---|
| Honours `HTTP_PROXY` or has a proxy setting | the proxy address; SOCKS only → `kage listen add socks5 127.0.0.1:1080` |
| Browser | `kage browser new P` (own profile, already proxied). The user's own browser: they set the proxy |
| One command that ignores proxies | Linux: `kage run -- CMD`. macOS: not supported, use `--tun` or `--transparent` below |
| Fixed backend URL you can change in the client | `kage listen add reverse 127.0.0.1:9443 --target https://api.t.com` |
| Not proxy-aware, but you control its DNS or hosts file | `kage net invisible true` (routes by `Host` or SNI) |
| Raw TCP or TLS protocol | `kage listen add tcp_reverse 127.0.0.1:9000 --target host:port` |
| HTTP/3 | `kage listen add quic_reverse 127.0.0.1:4433 --target https://t.com`, or `socks5` with `--udp` |
| DNS lookups | `kage listen add dns 127.0.0.1:5353`; rows read `QUERY dns://name/?type=A` |
| Android emulator | device proxy `10.0.2.2:PORT` (the host's loopback) |
| Phone, IoT or VM on the network | WireGuard (below): captures apps that ignore the proxy setting too |

```bash
kage listen add wireguard 0.0.0.0:51820 --public   # --target <LAN-IP> if the device must dial another address
kage listen devices --reveal                       # items[0].conf: the config to import on the device
```
The device's rows, DNS lookups too, carry its name as source tag. TUN and transparent mode as root are start flags of
kaged, so the running one has to stop first (`kage daemon stop`, refused while other sessions have work): `kage proxy
--tun NAME` and `--transparent ADDR` print the routes or pf rules still to add.
A listener on a non-loopback address is open to that network: ask the user first (`listen add` needs `--public`).

## 2. CA trust
| Client | Trust |
|---|---|
| curl, Python requests, Node, OpenSSL tools | done by `kage env` |
| Other CLI or library | point its CA option at the file `kage ca` prints |
| Device going through the proxy | open `http://kage/ca.pem` on it; through WireGuard: `http://10.66.0.1/` |
| Host browsers | `kage ca status`, then `kage ca trust --keychain` (macOS) or `kage ca trust [--system]` (Linux): changes the user's trust store, ask first |

- iOS: install the profile, then enable it in Settings → General → About → Certificate Trust Settings.
- Android 7+ apps ignore user CAs unless their network security config allows them: a system-store CA needs root.
- CA trusted and one app still fails → certificate pinning: unpin the app, or `kage net pass add HOST` to relay it unrecorded.

## 3. Nothing shows up
1. `curl -s http://kage/api/status` fails → that shell is not using the proxy: re-run `eval "$(kage env)"`, check `NO_PROXY`.
   It answers and only some hosts are missing → `NO_PROXY` names them (often `127.0.0.1`): `unset NO_PROXY no_proxy`.
2. `kage ls --scope all --since 5m`: rows appear → they were only out of scope.
3. `kage config show`: `proxy.capture` is false → nothing is recorded; set it to true.
4. `kage net show`: the host is under passthrough, or an intercept-only list leaves it out.
5. Client reports a TLS error → §2. No connection at all → the client ignores the proxy: pick another row in §1.
6. Browser traffic missing only for some hosts → HTTP/3 goes around an HTTP proxy: disable QUIC in that client.

## 4. Listeners and network
| Task | Command |
|---|---|
| network | `kage net show`, `net verify true`, `net ca add ca.pem`, `net cert add '*.api.t' c.pem --key k.pem`, `net pass add '*.apple.com' [--only]`, `net route add '*.corp' socks5h://h:1080\|wireguard://us\|direct`, `net invisible true`; `kaged --reverse 127.0.0.1:9443=https://t.com`, `kaged --dns 127.0.0.1:5353` (DNS queries recorded as `QUERY dns://name/?type=A`); at runtime without a kaged restart: `kage listen add reverse\|tcp_reverse\|quic_reverse\|transparent\|transparent_udp\|dns\|socks5\|wireguard IP:PORT [--target U] [--public] [--persist false]`, `kage listen ls`, `kage listen rm ID` |
| exit through a VPN | `kage net wg add us @wg0.conf` (wg-quick file, shared by every project), then `kage config set net.upstream wireguard://us` or `net route add HOST wireguard://us`; `wireguard://us,jp` takes the next tunnel while one is down, `wireguard://us,jp?mode=rotate` spreads hosts over them; `net wg ls` (state, error), `net wg rm us` |

- **WireGuard upstreams** carry TCP, UDP and HTTP/3. Requests answer 502 while no named tunnel works: read `error` in
  `net wg ls`; nothing goes out directly. Each program connected at the same time needs its own config.
  While a `net route` leads into a tunnel, a CONNECT to an IP (SOCKS5, TCP reverse, HTTP) is answered before the
  target is dialed: a port scan through kage by IP then sees every port open.
- **mTLS / pinned / thick clients**: `net cert add`, `net pass add` for pinned hosts,
  `net invisible true` for non-proxy-aware clients, `kaged --reverse LISTEN=URL` for a fixed backend.

## 5. Change live traffic
Test on a recorded exchange before you enable anything; remove rules and turn intercept off when done, since they apply to every client of the proxy.

| Task | Command |
|---|---|
| intercept | `kage icpt on [--responses] [--websocket] [--ws-dir c2s\|s2c] [--methods POST] [--host '*.t.com'] [--url-regex RE] [--filter 'f.path.starts_with("/api/")'] [--timeout 0]`, `icpt ls`, `icpt fwd N [--headers '[["X","y"]]'] [--body @f]`, `icpt drop N` |
| match/replace | `kage rewrite add --name n [--phase response\|ws_message] [--direction c2s\|s2c] [--scope in\|out] [--host H] [--url-regex RE] --set-header 'X: y' \| --del-header H \| --replace RE --with T [--in body\|url\|header:Name]`; `rewrite ls`, `rewrite set N --enabled false`, `rewrite test ID --id N`, `rewrite trace ID` |
| Rhai hooks | `kage hook add --name n --phase request\|response\|ws_message --source @hook.rhai`; `hook test ID --id N`, `hook ls`, `hook rm N` |
| live taps | `kage tap add 'f.status >= 500 \|\| f.resp_body.contains("Traceback")' --name errors` → `tap` events; `tap ls`, `tap rm N` |

- **Live traffic shaping**: `rewrite add` / `hook add` apply to every proxied flow (and
  `send --hooks`); dry-run first with `rewrite test ID` / `hook test ID`, audit with `rewrite trace ID`.
  Never cite an edited response (`--edited`) as the target's answer: it is what the client was shown.
  Rhai filters see `f.method`, `f.host`, `f.path`, `f.query`, `f.url`, `f.status`, `f.req_headers`,
  `f.resp_headers`, `f.req_body`, `f.resp_body`, `f.ws_text`, `f.phase`, `f.tag`, `f.origin`.
- **WebSocket**: `icpt on --websocket --filter 'f.ws_text.contains("transfer")'` holds matching
  messages; `icpt fwd N --body '…'` edits; `ws send ID MSG` injects into the live socket.
