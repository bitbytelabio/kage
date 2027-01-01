# Proxy and network

`kage` talks to `kaged`, one daemon per project data directory, started on demand (keep both binaries side by side, or set `KAGED`). The proxy listens on `127.0.0.1:8080`, or on a free port when that one is taken, and keeps the port for the project (`kage daemon status` shows it); fix it with `kage config set proxy.listen 127.0.0.1:8080` (applies on restart).

Run `kaged` in the foreground with listener flags via `kage proxy`:

```sh
kage proxy
```

The capture proxy is transparent to `scope.enforce`: it records proxied clients without blocking them (see DR-1 in `docs/decisions.md`).

## CA trust

One CA serves every project for the current user:

- `$XDG_STATE_HOME/kage/ca/`, if set
- `~/Library/Application Support/kage/ca/` on macOS
- `~/.local/state/kage/ca/` on Linux

Print the CA certificate path:

```sh
kage ca
```

Manage OS trust stores that browsers read:

```sh
kage ca status                           # cert path, SHA-256, and whether the store trusts it
kage ca trust                            # Linux: NSS shared DB (needs certutil); also done on profile start
kage ca trust --system                   # Linux: also system store (/etc/ssl, update-ca-*; runs sudo)
kage ca trust --keychain                 # macOS: login Keychain, trusted by every app of this user
kage ca untrust [--keychain] [--system]  # Linux: stops profile starts from re-adding to NSS until `kage ca trust`
```

Devices routed through the proxy can fetch the CA from `http://kage/ca.pem` (or `http://10.66.0.1/` through WireGuard). Browser profiles trust it through the OS store when present, or by SPKI flag otherwise.

- **iOS:** install the profile, then enable it under Settings → General → About → Certificate Trust Settings.
- **Android 7+:** apps ignore user CAs unless their network security config allows them; a system-store CA needs root.
- **Certificate pinning:** unpin the app, or bypass MITM with `kage net pass add HOST`.

Trust this CA only in a dedicated testing environment and remove trust when finished.

## Capture modes and listeners

| Client | How to capture |
| --- | --- |
| Honours `HTTP_PROXY` / proxy settings | Proxy URL from `eval "$(kage env)"` (`http://k:<tag>@127.0.0.1:PORT`). |
| SOCKS-only client | `kage proxy --socks5 127.0.0.1:1080` or `kage listen add socks5 127.0.0.1:1080`. |
| Browser | `kage browser new NAME` (own proxied profile), or point your browser at the proxy. |
| Single command ignoring proxies (Linux) | `kage run -- CMD` (isolated user + network namespace routed through `kaged`). |
| Fixed backend URL | `kage proxy --reverse 127.0.0.1:9443=https://api.example.com` or `kage listen add reverse …`. |
| Client redirected by DNS / hosts file | `kage net invisible true` (routes by `Host` or SNI). |
| Raw TCP or TLS protocol | `kage listen add tcp_reverse 127.0.0.1:9000 --target host:port`. |
| HTTP/3 | `kage proxy --quic-reverse 127.0.0.1:4433=https://example.com`, `--socks5-udp`, or `--transparent-udp`. |
| DNS queries | `kage proxy --dns 127.0.0.1:5353` (recorded as `QUERY dns://name/?type=A`). |
| Android emulator | Set device proxy to `10.0.2.2:PORT`. |
| Phone, IoT, or VM on the network | `kage listen add wireguard 0.0.0.0:51820 --public` (see [WireGuard devices](#wireguard-devices)). |

Add, list, and remove listeners on a running `kaged` (persisted in `kage.toml` unless `--persist false`). Non-loopback addresses require `--public` (DR-18):

```sh
kage listen add reverse 127.0.0.1:9443 --target https://api.example.com
kage listen ls
kage listen rm ID
```

Supported `listen add` kinds: `reverse`, `tcp_reverse`, `quic_reverse`, `transparent`, `transparent_udp`, `dns`, `socks5`, and `wireguard`. Listeners created from `kaged` flags appear as `source: "cli"` and cannot be removed at runtime. In the desktop app, they are under **Settings → Proxy listener → Add listener…**.

`--tun NAME` and `--transparent ADDR` (as root) are startup flags of `kaged`/`kage proxy`; they print the routes or `pf` rules still to add. Stop the managed daemon first if one is running (`kage daemon stop`).

### WireGuard devices

A `wireguard` listener captures all traffic of a phone or another device, including apps that ignore proxy settings:

```sh
kage listen add wireguard 0.0.0.0:51820 --public            # add --target HOST when devices dial another address
kage listen devices                                         # has the device connected?
kage listen devices --reveal | head -1 | jq -r .conf        # the config to import; holds the device's private key
```

Import the config in the device's WireGuard app, turn the tunnel on, and open `http://10.66.0.1/` on the device to install the CA. The device's traffic and DNS lookups carry its name as source tag. The config names this computer's network address unless `--target` gives another `host[:port]`.

In the desktop app, choose the kind `wireguard` in **Add listener…**; **Devices** then shows the config as text and as a QR code to scan, and whether the device is connected.

`kage proxy --wireguard 0.0.0.0:51820 --wireguard-endpoint <LAN-IP>` starts the same listener with `kaged` and prints the config.

## Network settings and upstreams

Network settings live in `kage-data/kage.toml` and apply live:

```sh
kage proxy --upstream http://127.0.0.1:8888
kage net show
kage net verify true
kage net ca add ca.pem
kage net cert add '*.mtls.example.com' client.pem --key client.key
kage net pass add '*.apple.com'                 # never MITMed (add --only for intercept-only list)
kage net route add '*.corp' socks5h://127.0.0.1:1080
kage net invisible true
```

WireGuard upstream tunnels are stored in `~/.kage/wireguard` and shared by all projects; `net wg ls` never shows a stored private key. They carry TCP, UDP, and HTTP/3, and fail with HTTP 502 rather than going direct when a tunnel is down:

```sh
kage net wg add us @wg0.conf
kage config set net.upstream wireguard://us
kage net route add '*.jp' 'wireguard://jp,us'                      # failover
kage net route add '*.example.com' 'wireguard://us,jp?mode=rotate' # rotate hosts across tunnels
kage net wg ls                                                     # state and error
kage net wg rm us                                                  # refused while this project uses it
```

In the desktop app, **Settings → Connections & TLS → WireGuard tunnels** adds tunnels from a wg-quick file or pasted text, shows their state and traffic, and removes them. The menu beside **Upstream proxy**, and beside the same field of a route, then chooses `Direct`, a tunnel, several tunnels with failover or rotation, or a proxy URL.

While a `net route` points into a WireGuard tunnel, a `CONNECT` to an IP (SOCKS5, TCP reverse, HTTP) is answered before dialing the target. Each concurrent client using WireGuard needs its own config.

PKCS#11 client keys are native modules loaded into `kaged`, so they must be allow-listed on the daemon command line (`kaged` or `kage proxy --pkcs11-module /abs/path/module.so`, DR-6).

## HTTP/3 and QUIC

Kage terminates QUIC with a leaf certificate signed by its CA, records each HTTP/3 exchange, and forwards over HTTP/3 (or TCP when the origin has no QUIC):

```sh
# Reverse listener: UDP 127.0.0.1:4433 acts as the origin.
kage proxy --quic-reverse 127.0.0.1:4433=https://example.com
# SOCKS5 UDP ASSOCIATE: intercepts QUIC on any port (other UDP is relayed).
kage proxy --socks5 127.0.0.1:1080 --socks5-udp
# Linux TPROXY.
kage proxy --transparent-udp 127.0.0.1:1082
```

Browsers do not send QUIC through an HTTP or SOCKS proxy. For a browser behind the HTTP proxy, `--upstream-h3 alt-svc` sends requests upstream over HTTP/3 once the origin advertises `Alt-Svc: h3`, and `--upstream-h3 force` tries HTTP/3 first for every HTTPS origin (falling back to TCP).

### Linux transparent UDP

`--transparent-udp` needs `CAP_NET_ADMIN` and TPROXY rules:

```sh
iptables -t mangle -A PREROUTING -p udp --dport 443 -j TPROXY --on-ip 127.0.0.1 --on-port 1082 --tproxy-mark 0x1/0x1
ip rule add fwmark 0x1 lookup 100 && ip route add local 0.0.0.0/0 dev lo table 100
```

For processes on the same host, mark their packets in `OUTPUT` so they loop back through `PREROUTING`:

```sh
iptables -t mangle -A OUTPUT -p udp --dport 443 -m owner --uid-owner <uid> -j MARK --set-mark 1
iptables -t mangle -A PREROUTING -i lo -p udp -m mark --mark 0x1 -j TPROXY --on-ip 127.0.0.1 --on-port 1082 --tproxy-mark 0x1/0x1
```

Run `kage` under a different uid than `<uid>`, or its own upstream datagrams will be diverted too.

## Troubleshooting missing traffic

1. `curl -s http://kage/api/status` fails: shell is not routed through the proxy; re-run `eval "$(kage env)"` and check `NO_PROXY`.
2. `kage ls --scope all --since 5m` shows rows: traffic is recorded but outside the current scope view.
3. `kage config show`: check that `proxy.capture` is `true`.
4. `kage net show`: check passthrough and intercept-only host lists.
5. TLS error: trust the CA (`kage ca status`). No connection at all: the client ignores `HTTP_PROXY`; pick another listener mode above.
6. Some browser hosts missing: disable QUIC in that browser (HTTP/3 bypasses HTTP proxies).
