#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Captures browser fingerprint profiles (TCP + QUIC) with `kage fp serve` and real browsers.

Local (macOS): Chrome, Firefox and Safari from /Applications.
Remote (--remote HOST, a Windows host reachable over ssh into cmd.exe): runs the oracle on this
Mac and launches Windows Chrome, Edge and Firefox over ssh with PowerShell -EncodedCommand in the
user's interactive desktop session (schtasks /IT), pointing them at this Mac over the network.
Mobile (local only): Chrome on an Android device or AVD over adb (--android SERIAL), and Safari
in a vphone iOS VM (--vphone NAME; trust the kage CA there once with --vphone-install-ca).

Usage:
  uv run scripts/fp-capture.py --kage target/release/kage [--browsers chrome,firefox,safari]
  uv run scripts/fp-capture.py --remote WINDOWS_HOST --browsers chrome,edge,firefox
  uv run scripts/fp-capture.py --browsers "" --android emulator-5554 --vphone myphone

The refresh procedure (versions, devices, registering profiles) is docs/browser-profiles.md.

Profiles land in --out (default crates/kage-engine/profiles). Browsers run with fresh profiles
and are closed afterwards. Chromium browsers accept the oracle by SPKI pin; Firefox gets an NSS
store trusting the kage CA in its fresh profile (needs NSS certutil: brew install nss); Safari
needs the CA in the login keychain (added here, which asks for your password, and removed at
the end). --no-trust skips both.
"""

import argparse
import base64
import hashlib
import http.server
import ipaddress
import json
import os
import queue
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAC_CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
MAC_FIREFOX = "/Applications/Firefox.app/Contents/MacOS/firefox"
WIN_CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
]
WIN_EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]
WIN_FIREFOX_PATHS = [
    r"C:\Program Files\Mozilla Firefox\firefox.exe",
    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
]
# NSS certutil (brew nss / libnss3-tools); macOS ships an unrelated `certutil` elsewhere.
NSS_CERTUTIL = shutil.which("certutil")
ANDROID_CHROME = "com.android.chrome"
ANDROID_CMDLINE = "/data/local/tmp/chrome-command-line"
IOS_SAFARI = "com.apple.mobilesafari"
# A name, not an IP, so the hello carries SNI; the oracle signs a leaf for any name.
FP_HOST = "kage-fp.test"


def profile_matches(pid: str, browser: str, os: str | None) -> bool:
    """Whether oracle profile id `pid` (`<browser>-<major>-<os>`) is `browser` on `os`."""
    return pid.startswith(f"{browser}-") and (os is None or pid.endswith(f"-{os}"))


class Oracle:
    """A running `kage fp serve` and its event lines."""

    def __init__(self, argv: list[str]):
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
        )
        self.lines: queue.Queue[str] = queue.Queue()
        self.seen: list[str] = []
        threading.Thread(target=self._pump, daemon=True).start()
        self.ca = self._expect("ca: ")
        self.spki = self._expect("spki: ")
        self.addr = self._expect("listening: ")

    def _pump(self) -> None:
        assert self.proc.stdout
        for line in self.proc.stdout:
            line = line.rstrip("\n")
            print(f"  oracle: {line}", flush=True)
            self.lines.put(line)

    def _expect(self, prefix: str, timeout: float = 600) -> str:
        end = time.time() + timeout
        while time.time() < end:
            try:
                line = self.lines.get(timeout=1)
            except queue.Empty:
                if self.proc.poll() is not None:
                    sys.exit(f"oracle exited before printing {prefix!r}")
                continue
            if line.startswith(prefix):
                return line[len(prefix):].strip()
            self.seen.append(line)
        sys.exit(f"oracle did not print {prefix!r}")

    def wait_event(
        self,
        kinds: tuple[str, ...],
        browser: str,
        timeout: float,
        os: str | None = None,
        since: int = 0,
    ) -> str | None:
        """The first event of `kinds` for `browser-*[-os]`; already seen ones from index
        `since` of `self.seen` on count."""
        def match(line: str) -> bool:
            kind, _, pid = line.partition(" ")
            return kind in kinds and profile_matches(pid, browser, os)

        for line in self.seen[since:]:
            if match(line):
                return line
        end = time.time() + timeout
        while time.time() < end:
            try:
                line = self.lines.get(timeout=1)
            except queue.Empty:
                continue
            self.seen.append(line)
            if match(line):
                return line
        return None

    def done(self, browser: str, os: str | None = None) -> bool:
        return any(
            line.startswith("done ") and profile_matches(line.split(" ", 1)[1], browser, os)
            for line in self.seen
        )

    def stop(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        time.sleep(1)
        while not self.lines.empty():
            self.seen.append(self.lines.get())


def firefox_prefs(port: int, quic: bool, host: str = "localhost", ipv4_only: bool = False) -> str:
    # The test mapping makes Firefox go straight to HTTP/3; without it the load stays on TCP.
    mapping = f"{host};h3=:{port}" if quic else ""
    return "\n".join(
        [
            *(['user_pref("network.dns.disableIPv6", true);'] if ipv4_only else []),
            'user_pref("network.http.http3.enable", true);',
            f'user_pref("network.http.http3.alt-svc-mapping-for-testing", "{mapping}");',
            'user_pref("network.http.http3.disable_when_third_party_roots_found", false);',
            'user_pref("security.enterprise_roots.enabled", true);',
            'user_pref("browser.shell.checkDefaultBrowser", false);',
            'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
            'user_pref("browser.aboutwelcome.enabled", false);',
            "",
        ]
    )


def nss_trust(profile: Path, ca: Path) -> None:
    """Creates the profile's NSS store (cert9.db, key4.db) trusting `ca` for TLS servers."""
    assert NSS_CERTUTIL, "NSS certutil not installed"
    db = f"sql:{profile}"
    subprocess.run([NSS_CERTUTIL, "-N", "-d", db, "--empty-password"], check=True)
    subprocess.run(
        [NSS_CERTUTIL, "-A", "-n", "kage-fp", "-t", "C,,", "-i", str(ca), "-d", db], check=True
    )


def force_quic(port: int, host: str = "localhost") -> list[str]:
    return [f"--origin-to-force-quic-on={host}:{port}"]


def chromium_flags(profile: str, spki: str, host_map: tuple[str, str] | None = None) -> list[str]:
    # Mapping a hostname keeps SNI on that name while routing straight to the oracle IP.
    pin = [f"--host-resolver-rules=MAP {host_map[0]} {host_map[1]}"] if host_map else []
    return [
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        f"--ignore-certificate-errors-spki-list={spki}",
        *pin,
    ]


def ca_sha1(pem_path: Path) -> str:
    pem = pem_path.read_text()
    b64 = "".join(
        line for line in pem.splitlines() if line and not line.startswith("-----")
    )
    return hashlib.sha1(base64.b64decode(b64)).hexdigest().upper()


def capture(oracle: Oracle, name: str, launch, url: str, os: str | None = None) -> None:
    """TCP first, then a fresh launch forced onto QUIC; `launch(url, quic)` returns a stopper."""
    print(f"== {name}" + (f" ({os})" if os else ""), flush=True)
    # A retry (iOS on the next host address) must not take an earlier attempt's event.
    since = len(oracle.seen)
    stop = launch(url, False)
    try:
        got = oracle.wait_event(("tcp", "done"), name, 30, os, since)
    finally:
        stop()
    if got is None:
        print(f"!! {name}: no TCP capture in 30 s", flush=True)
        return
    if oracle.done(name, os):
        return
    stop = launch(url, True)
    try:
        got = oracle.wait_event(("done",), name, 60, os, since)
    finally:
        stop()
    if got is None:
        print(f"!! {name}: no QUIC capture in 60 s", flush=True)


def capture_android(oracle: Oracle, args: argparse.Namespace) -> None:
    """Chrome on an adb device (an AVD), with flags from Chrome's command-line file."""

    def adb(*a: str, **kw) -> subprocess.CompletedProcess:
        return subprocess.run(["adb", "-s", args.android, *a], **kw)

    def out(*a: str) -> subprocess.CompletedProcess:
        return adb(*a, capture_output=True, text=True)

    if out("get-state").stdout.strip() != "device":
        sys.exit(f"adb: {args.android} not ready")
    if not out("shell", "pm", "path", ANDROID_CHROME).stdout.strip():
        sys.exit(
            f"Chrome not installed on {args.android}: use a google_apis_playstore image "
            "and update Chrome in Play Store"
        )
    version = out("shell", "dumpsys", "package", ANDROID_CHROME).stdout
    version = next((line.strip() for line in version.splitlines() if "versionName" in line), "?")
    print(f"== android chrome {version}", flush=True)
    # A user build reads the flags file only for the debug app (or with the non-rooted flag).
    debug_app = out("shell", "settings", "get", "global", "debug_app").stdout.strip()
    if out("shell", "getprop", "ro.debuggable").stdout.strip() != "1":
        adb("shell", "am", "set-debug-app", "--persistent", ANDROID_CHROME, check=True)
    # Android 17 gates connections to the host (10.0.2.2) behind the local network permission;
    # older releases do not know it and fail the grant harmlessly.
    perm = "android.permission.ACCESS_LOCAL_NETWORK"
    out("shell", "pm", "clear-permission-flags", ANDROID_CHROME, perm, "user-set", "user-fixed")
    out("shell", "pm", "grant", ANDROID_CHROME, perm)
    backup = out("shell", "cat", ANDROID_CMDLINE)
    url = f"https://{FP_HOST}:{args.port}/"

    def launch(target: str, quic: bool):
        flags = [
            "_",
            f"--ignore-certificate-errors-spki-list={oracle.spki}",
            # Chrome splits the file on spaces outside quotes.
            f'"--host-resolver-rules=MAP {FP_HOST} {args.android_host}"',
            "--disable-fre",
            "--no-first-run",
            "--no-default-browser-check",
            *([f"--origin-to-force-quic-on={FP_HOST}:{args.port}"] if quic else []),
        ]
        adb("shell", "am", "force-stop", ANDROID_CHROME, check=True)
        adb("shell", f"echo {shlex.quote(' '.join(flags))} > {ANDROID_CMDLINE}", check=True)
        adb(
            "shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", target, ANDROID_CHROME,
            stdout=subprocess.DEVNULL,
            check=True,
        )

        def stop() -> None:
            adb("shell", "am", "force-stop", ANDROID_CHROME, check=False)

        return stop

    try:
        capture(oracle, "chrome", launch, url, os="android")
        if not oracle.wait_event(("tcp", "done"), "chrome", 0, os="android"):
            print(
                "!! a certificate error in Chrome means it ignored the flags file: enable "
                "chrome://flags/#enable-command-line-on-non-rooted-devices once, then rerun",
                flush=True,
            )
    finally:
        if backup.returncode == 0:
            adb("shell", f"echo {shlex.quote(backup.stdout.rstrip(chr(10)))} > {ANDROID_CMDLINE}")
        else:
            adb("shell", "rm", "-f", ANDROID_CMDLINE)
        if debug_app in ("", "null"):
            adb("shell", "am", "clear-debug-app")
        elif debug_app != ANDROID_CHROME:
            adb("shell", "am", "set-debug-app", "--persistent", debug_app)
        adb("shell", "am", "force-stop", ANDROID_CHROME, check=False)


def vphone_sock(name: str) -> Path:
    root = Path(os.environ.get("VPHONE_LIBRARY_ROOT", Path.home() / ".vphone/machines"))
    sock = root / name / "vphone.sock"
    if not sock.exists():
        sys.exit(f"start the VM first: vphone-cli vm launch {name} --detach")
    return sock


def vphone_send(sock: Path, request: dict) -> dict:
    """One request on the machine socket; the reply is one JSON line."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(str(sock))
        s.sendall((json.dumps(request) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.split(b"\n", 1)[0] or b"{}")


def vphone_rpc(sock: Path, method: str, params: dict, check: bool = True) -> dict:
    """One vphoned call: `{"ok":…, "result"|"error", "guest_error"?}`."""
    reply = vphone_send(sock, {"t": "rpc", "method": method, "params": params})
    if check and not reply.get("ok"):
        sys.exit(f"vphoned {method}: {reply.get('error') or reply}")
    return reply


def vphone_guest_ip(sock: Path) -> ipaddress.IPv4Address | None:
    """The NAT guest's address, from macOS's DHCP leases (`hw_address=1,b6:8b:6e:d:46:48`)."""
    mac = (vphone_send(sock, {"t": "network"}).get("result") or {}).get("mac", "")

    def norm(m: str) -> str:
        return ":".join(f"{int(x, 16):02x}" for x in m.split(":") if x)

    try:
        leases = Path("/var/db/dhcpd_leases").read_text()
    except OSError:
        return None
    for block in leases.split("}"):
        fields = dict(line.strip().split("=", 1) for line in block.splitlines() if "=" in line)
        if mac and norm(fields.get("hw_address", "").partition(",")[2]) == norm(mac):
            return ipaddress.IPv4Address(fields["ip_address"])
    return None


def vphone_hosts(args: argparse.Namespace, sock: Path) -> list[str]:
    """Host addresses the VM may reach the oracle on: the bridge on the NAT guest's subnet (its
    gateway; UDP from a NAT guest to the en0 address does not arrive), then en0 (bridged)."""
    if args.vphone_host_ip:
        return [args.vphone_host_ip]
    guest = vphone_guest_ip(sock)
    hosts: list[str] = []
    ifaces = subprocess.run(["ifconfig", "-l"], capture_output=True, text=True).stdout.split()
    for iface in [*(i for i in ifaces if i.startswith("bridge")), "en0"]:
        # `ipconfig getifaddr` does not report bridge addresses; ifconfig does.
        info = subprocess.run(["ifconfig", iface], capture_output=True, text=True).stdout
        inet = next((line.split() for line in info.splitlines() if line.strip().startswith("inet ")), None)
        if not inet:
            continue
        ip, mask = inet[1], int(inet[3], 16)
        net = ipaddress.IPv4Network(f"{ip}/{bin(mask).count('1')}", strict=False)
        # Other VMs' bridges (OrbStack, Docker) are on other subnets.
        if iface == "en0" or guest is None or guest in net:
            hosts.append(ip)
    if not hosts:
        sys.exit("no host IP for the VM; pass --vphone-host-ip")
    return hosts


def capture_ios(oracle: Oracle, args: argparse.Namespace) -> None:
    """Safari in a vphone VM. iOS Safari keeps its HTTP/2 connection and takes the oracle's
    Alt-Svc only for a new one, so the QUIC pass restarts Safari."""
    sock = vphone_sock(args.vphone)
    # A locked or dark screen suspends Safari before its page script runs.
    auto_lock = vphone_rpc(sock, "display.auto_lock", {})["result"]["auto_lock_seconds"]
    vphone_rpc(sock, "display.auto_lock.set", {"seconds": 0})

    def launch(target: str, quic: bool):
        vphone_rpc(sock, "screen.unlock", {})
        vphone_rpc(sock, "apps.open_url", {"url": target, "bundle_id": IOS_SAFARI})
        return lambda: vphone_rpc(sock, "apps.terminate", {"bundle_id": IOS_SAFARI}, check=False)

    try:
        for ip in vphone_hosts(args, sock):
            # sslip.io resolves <label>.<a-b-c-d>.sslip.io to a.b.c.d; the name gives the hello
            # SNI, and a fresh label per run leaves Safari no Alt-Svc remembered from an earlier
            # run, so the first pass is TCP.
            url = f"https://kage-{int(time.time())}.{ip.replace('.', '-')}.sslip.io:{args.port}/"
            capture(oracle, "safari", launch, url, os="ios")
            if oracle.done("safari", "ios"):
                break
            print(f"!! safari-ios: no QUIC capture via {ip}", flush=True)
    finally:
        vphone_rpc(sock, "display.auto_lock.set", {"seconds": auto_lock or 0}, check=False)


def vphone_install_ca(args: argparse.Namespace, ca: Path) -> None:
    """Trusts the per-user kage CA in the VM, once per VM."""
    sock = vphone_sock(args.vphone)
    pem = ca.read_text()
    # The method always needs force; running --vphone-install-ca is the confirmation.
    reply = vphone_rpc(sock, "security.ca_install", {"pem": pem, "force": True}, check=False)
    if reply.get("ok"):
        print(f"== kage CA trusted in {args.vphone}: {reply.get('result')}", flush=True)
        return
    if (reply.get("guest_error") or {}).get("code") != "not_found":
        sys.exit(f"vphoned security.ca_install: {reply.get('error') or reply}")
    # An older guest without security.ca_install: serve the CA and let the user trust it.
    body = pem.encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/kage-ca.crt":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("0.0.0.0", args.ca_port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://{vphone_hosts(args, sock)[0]}:{args.ca_port}/kage-ca.crt"
        print(f"== opening {url} in {args.vphone}", flush=True)
        vphone_rpc(sock, "apps.open_url", {"url": url, "bundle_id": IOS_SAFARI})
        print(
            "In the VM window:\n"
            "  1. tap Allow to download the configuration profile;\n"
            "  2. Settings > General > VPN & Device Management > the kage CA profile > Install;\n"
            "  3. Settings > General > About > Certificate Trust Settings > enable full trust"
            " for it.",
            flush=True,
        )
        input("press Enter once the CA is trusted… ")
    finally:
        server.shutdown()


def run_local(args: argparse.Namespace) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="kage-fp-"))
    captures = tmp / "captures"
    oracle = Oracle(
        [
            args.kage,
            "--data",
            str(tmp / "data"),
            "fp",
            "serve",
            "--listen",
            f"[::]:{args.port}",
            "--out",
            str(captures),
        ]
    )
    url = f"https://localhost:{args.port}/"
    browsers = args.browsers.split(",")
    ca = Path(oracle.ca)
    trusted = False
    try:
        if args.vphone_install_ca:
            vphone_install_ca(args, ca)
            return captures
        # Firefox trusts the CA through its own NSS store when certutil (brew nss) is there;
        # Safari only trusts the login keychain.
        keychain = {"safari"} if NSS_CERTUTIL else {"firefox", "safari"}
        if not args.no_trust and (keychain & set(browsers)):
            print("== trusting the kage CA (macOS may ask for your password)", flush=True)
            # Set first: a cancelled trust prompt can leave the certificate imported.
            trusted = True
            subprocess.run(
                [
                    "security",
                    "add-trusted-cert",
                    "-r",
                    "trustRoot",
                    "-k",
                    str(Path.home() / "Library/Keychains/login.keychain-db"),
                    str(ca),
                ],
                check=True,
            )
        if "chrome" in browsers:

            def launch(target: str, quic: bool):
                profile = tempfile.mkdtemp(prefix="kage-fp-chrome-")
                extra = force_quic(args.port) if quic else []
                p = subprocess.Popen(
                    [
                        args.chrome_bin,
                        *chromium_flags(profile, oracle.spki),
                        "--use-mock-keychain",
                        "--password-store=basic",
                        *extra,
                        target,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

                def stop() -> None:
                    p.terminate()
                    try:
                        p.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                    shutil.rmtree(profile, ignore_errors=True)

                return stop

            capture(oracle, "chrome", launch, url)
        if "firefox" in browsers:

            def launch_firefox(target: str, quic: bool):
                profile = Path(tempfile.mkdtemp(prefix="kage-fp-firefox-"))
                (profile / "user.js").write_text(firefox_prefs(args.port, quic))
                if NSS_CERTUTIL:
                    nss_trust(profile, ca)
                p = subprocess.Popen(
                    [MAC_FIREFOX, "-no-remote", "-profile", str(profile), target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

                def stop() -> None:
                    p.terminate()
                    try:
                        p.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                    shutil.rmtree(profile, ignore_errors=True)

                return stop

            capture(oracle, "firefox", launch_firefox, url)
        if "safari" in browsers:
            print("== safari", flush=True)
            was_running = (
                subprocess.run(["pgrep", "-x", "Safari"], capture_output=True).returncode == 0
            )
            targets = [url]
            ip = subprocess.run(
                ["ipconfig", "getifaddr", "en0"], capture_output=True, text=True
            ).stdout.strip()
            if ip:
                targets.append(f"https://{ip}:{args.port}/")
            for target in targets:
                subprocess.run(["open", "-a", "Safari", target], check=False)
                if oracle.wait_event(("done",), "safari", 90):
                    break
                print(f"!! safari: no QUIC capture from {target}", flush=True)
            prefix = f"https://localhost:{args.port}"
            close = (
                'tell application "Safari" to close (every tab of every window whose URL '
                f'starts with "{prefix}" or URL contains ":{args.port}/")'
            )
            subprocess.run(["osascript", "-e", close], check=False)
            if not was_running:
                subprocess.run(["osascript", "-e", 'quit app "Safari"'], check=False)
        if args.android:
            capture_android(oracle, args)
        if args.vphone:
            capture_ios(oracle, args)
    finally:
        oracle.stop()
        if trusted:
            subprocess.run(
                [
                    "security",
                    "delete-certificate",
                    "-Z",
                    ca_sha1(ca),
                    str(Path.home() / "Library/Keychains/login.keychain-db"),
                ],
                check=False,
            )
    return captures


def ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def win_quote(arg: str) -> str:
    return f'"{arg}"' if (" " in arg or "\t" in arg) else arg


def powershell(host: str, script: str, **kw) -> subprocess.CompletedProcess:
    """Runs a PowerShell script on a Windows ssh host; -EncodedCommand avoids cmd.exe quoting."""
    script = "$ProgressPreference = 'SilentlyContinue'; " + script
    encoded = base64.b64encode(script.encode("utf-16-le")).decode()
    return subprocess.run(
        ["ssh", host, f"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}"], **kw
    )


def remote_host_ip(host: str, override: str | None) -> str:
    """This machine's IPv4 address on the route to `host`."""
    if override:
        return override
    cfg = subprocess.run(["ssh", "-G", host], capture_output=True, text=True, check=True).stdout
    target = next(
        (line.split(None, 1)[1] for line in cfg.splitlines() if line.startswith("hostname ")),
        host,
    )
    info = socket.getaddrinfo(target, None, socket.AF_INET)
    if not info:
        sys.exit(f"could not resolve IPv4 address for {host} ({target}); pass --remote-host-ip")
    dest = info[0][4][0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((dest, 9))
        return s.getsockname()[0]


def win_browser_path(host: str, candidates: list[str], label: str) -> str:
    items = ", ".join(ps_quote(c) for c in candidates)
    ps = (
        f"foreach ($p in @({items})) {{ "
        "$e = [Environment]::ExpandEnvironmentVariables($p); "
        "if (Test-Path -LiteralPath $e) { Write-Output $e; break } }"
    )
    res = powershell(host, ps, capture_output=True, text=True, check=True)
    path = res.stdout.strip().splitlines()[0] if res.stdout.strip() else ""
    if not path:
        sys.exit(f"{label} not found on {host}")
    return path


def launch_win_interactive(host: str, exe: str, args: list[str], marker: str) -> str:
    """Runs `exe args...` inside the logged-in Windows desktop session via `schtasks /IT`.

    Unlike `--headless=new` (which adds `HeadlessChrome/` to Chromium's User-Agent) or a direct
    SSH child (killed when the SSH session exits), the scheduled task captures the real desktop
    browser identity and stays alive until `cleanup_win_browser` stops it.
    """
    cmdline = f'start "" "{exe}" ' + " ".join(win_quote(a) for a in args)
    bat = f"@echo off\r\n{cmdline}\r\n"
    bat_b64 = base64.b64encode(bat.encode("ascii")).decode()
    task = f"kage-fp-{marker}"
    ps = (
        f"$bat = Join-Path $env:TEMP {ps_quote(marker + '.cmd')}; "
        f"[IO.File]::WriteAllBytes($bat, [Convert]::FromBase64String({ps_quote(bat_b64)})); "
        f"schtasks /Create /F /SC ONCE /ST 23:59 /TN {ps_quote(task)} "
        "/TR ('\"' + $bat + '\"') /IT | Out-Null; "
        "if ($LASTEXITCODE -ne 0) { throw 'schtasks /Create failed (is a user logged in on the desktop?)' }; "
        f"schtasks /Run /TN {ps_quote(task)} | Out-Null; "
        "if ($LASTEXITCODE -ne 0) { throw 'schtasks /Run failed' }"
    )
    powershell(host, ps, check=True)
    return task


def cleanup_win_browser(host: str, exe_name: str, marker: str, task: str | None) -> None:
    """Stops only the browser instance using `marker` and removes its temp files and task."""
    proc_filter = ps_quote(f"name='{exe_name}'")
    like_pat = ps_quote(f"*{marker}*")
    ps = (
        f"Get-CimInstance Win32_Process -Filter {proc_filter} | "
        f"Where-Object {{ $_.CommandLine -like {like_pat} }} | "
        "ForEach-Object { taskkill /PID $_.ProcessId /T /F 2>$null | Out-Null }; "
        "Start-Sleep -Milliseconds 500; "
        f"Remove-Item -Recurse -Force (Join-Path $env:TEMP {ps_quote(marker)}) -ErrorAction SilentlyContinue; "
        f"Remove-Item -Force (Join-Path $env:TEMP {ps_quote(marker + '.cmd')}) -ErrorAction SilentlyContinue"
    )
    if task:
        ps += f"; schtasks /Delete /F /TN {ps_quote(task)} 2>$null | Out-Null"
    powershell(host, ps, check=False)


def run_remote(args: argparse.Namespace) -> Path:
    host = args.remote
    host_ip = remote_host_ip(host, args.remote_host_ip)
    tmp = Path(tempfile.mkdtemp(prefix="kage-fp-"))
    captures = tmp / "captures"
    oracle = Oracle(
        [
            args.kage,
            "--data",
            str(tmp / "data"),
            "fp",
            "serve",
            "--listen",
            f"[::]:{args.port}",
            "--out",
            str(captures),
        ]
    )
    ca = Path(oracle.ca)
    browsers = [b for b in args.browsers.split(",") if b]
    print(f"== remote {host} -> oracle {host_ip}:{args.port}", flush=True)
    try:
        win_temp = powershell(host, "$env:TEMP", capture_output=True, text=True, check=True).stdout.strip()
        if not win_temp:
            sys.exit(f"could not read %TEMP% on {host}")

        def chromium(name: str, candidates: list[str], exe_name: str):
            exe = win_browser_path(host, candidates, f"{name} ({exe_name})")
            url = f"https://{FP_HOST}:{args.port}/"

            def launch(target: str, quic: bool):
                marker = f"kage-fp-{name}-{time.time_ns()}"
                profile = f"{win_temp}\\{marker}"
                extra = force_quic(args.port, FP_HOST) if quic else []
                flags = [*chromium_flags(profile, oracle.spki, (FP_HOST, host_ip)), *extra, target]
                task = launch_win_interactive(host, exe, flags, marker)
                return lambda: cleanup_win_browser(host, exe_name, marker, task)

            return launch, url

        if "chrome" in browsers:
            launch, url = chromium("chrome", WIN_CHROME_PATHS, "chrome.exe")
            capture(oracle, "chrome", launch, url)
        if "edge" in browsers:
            launch, url = chromium("edge", WIN_EDGE_PATHS, "msedge.exe")
            capture(oracle, "edge", launch, url)
        if "firefox" in browsers:
            exe = win_browser_path(host, WIN_FIREFOX_PATHS, "firefox (firefox.exe)")
            # sslip.io gives real SNI without editing Windows's hosts file; a fresh label keeps
            # Alt-Svc empty on the TCP pass.
            ff_host = f"kage-{time.time_ns()}.{host_ip.replace('.', '-')}.sslip.io"
            url = f"https://{ff_host}:{args.port}/"

            def launch_firefox(target: str, quic: bool):
                marker = f"kage-fp-firefox-{time.time_ns()}"
                win_profile = f"{win_temp}\\{marker}"
                staged = Path(tempfile.mkdtemp(prefix="kage-fp-firefox-"))
                task = None
                try:
                    (staged / "user.js").write_text(
                        firefox_prefs(args.port, quic, host=ff_host, ipv4_only=True)
                    )
                    if NSS_CERTUTIL and not args.no_trust:
                        nss_trust(staged, ca)
                    powershell(
                        host,
                        f"New-Item -ItemType Directory -Force -Path {ps_quote(win_profile)} | Out-Null",
                        check=True,
                    )
                    remote_dir = win_profile.replace("\\", "/")
                    files = [str(f) for f in staged.iterdir() if f.is_file()]
                    subprocess.run(["scp", "-q", *files, f"{host}:{remote_dir}/"], check=True)
                    task = launch_win_interactive(
                        host, exe, ["-no-remote", "-profile", win_profile, target], marker
                    )
                except BaseException:
                    cleanup_win_browser(host, "firefox.exe", marker, task)
                    raise
                finally:
                    shutil.rmtree(staged, ignore_errors=True)
                return lambda: cleanup_win_browser(host, "firefox.exe", marker, task)

            capture(oracle, "firefox", launch_firefox, url)
    finally:
        oracle.stop()
    return captures


def ja4(msg: bytes, transport: str) -> str:
    """FoxIO JA4 of a ClientHello handshake message (as kage computes it)."""
    def grease(v: int) -> bool:
        return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF

    def u16s(b: bytes) -> list[int]:
        return [int.from_bytes(b[i : i + 2]) for i in range(0, len(b) - 1, 2)]

    pos = 4 + 2 + 32
    pos += 1 + msg[pos]
    n = int.from_bytes(msg[pos : pos + 2])
    ciphers = [c for c in u16s(msg[pos + 2 : pos + 2 + n]) if not grease(c)]
    pos += 2 + n
    pos += 1 + msg[pos]
    end = pos + 2 + int.from_bytes(msg[pos : pos + 2])
    pos += 2
    exts, sigalgs, versions, alpn = [], [], [], b""
    while pos + 4 <= end:
        ty = int.from_bytes(msg[pos : pos + 2])
        ln = int.from_bytes(msg[pos + 2 : pos + 4])
        data = msg[pos + 4 : pos + 4 + ln]
        pos += 4 + ln
        if grease(ty):
            continue
        exts.append(ty)
        if ty == 0x000D:
            sigalgs = [s for s in u16s(data[2:]) if not grease(s)]
        elif ty == 0x002B:
            versions = [v for v in u16s(data[1:]) if not grease(v)]
        elif ty == 0x0010 and len(data) > 3:
            alpn = data[3 : 3 + data[2]]
    version = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(
        max(versions) if versions else int.from_bytes(msg[4:6]), "00"
    )
    a = (chr(alpn[0]) + chr(alpn[-1])) if alpn else "00"
    def h(vals: list[int]) -> str:
        return ",".join(f"{v:04x}" for v in vals)

    def sha(text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:12]

    c_in = h(sorted(e for e in exts if e not in (0x0000, 0x0010)))
    if sigalgs:
        c_in += "_" + h(sigalgs)
    sni = "d" if 0x0000 in exts else "i"
    return (
        f"{transport}{version}{sni}{min(len(ciphers), 99):02}{min(len(exts), 99):02}{a}_"
        f"{sha(h(sorted(ciphers))) if ciphers else '000000000000'}_{sha(c_in) if exts else '000000000000'}"
    )


def records_to_msg(records: bytes) -> bytes:
    out, pos = b"", 0
    while pos + 5 <= len(records) and records[pos] == 0x16:
        n = int.from_bytes(records[pos + 3 : pos + 5])
        out += records[pos + 5 : pos + 5 + n]
        pos += 5 + n
    return out


def summary(out: Path, ids: list[str]) -> None:
    print(f"\n{'id':<22} {'ja4':<38} {'quic ja4':<38} h3 settings")
    for pid in ids:
        p = json.loads((out / f"{pid}.json").read_text())
        tcp = ja4(records_to_msg(bytes.fromhex(p["tcp"]["hello"])), "t")
        quic = p.get("quic") or {}
        qja4 = ja4(bytes.fromhex(quic["hello"]), "q") if quic else "-"
        settings = ",".join(
            f"{s['known']['id']}={s['known']['value']}" if "known" in s else "GREASE"
            for s in (quic.get("h3") or {}).get("settings", [])
        )
        print(f"{pid:<22} {tcp:<38} {qja4:<38} {settings or '-'}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kage", default=str(ROOT / "target/release/kage"))
    ap.add_argument("--out", default=str(ROOT / "crates/kage-engine/profiles"))
    ap.add_argument("--browsers", default="chrome,firefox,safari")
    ap.add_argument("--chrome-bin", default=MAC_CHROME, help="macOS Chrome binary path")
    ap.add_argument("--remote", help="Windows ssh host (cmd.exe); oracle stays on this Mac")
    ap.add_argument("--remote-host-ip", help="this Mac's IPv4 address as the Windows host sees it")
    ap.add_argument("--port", type=int, default=4433)
    ap.add_argument("--no-trust", action="store_true")
    ap.add_argument("--android", metavar="SERIAL", help="adb serial of an Android device, e.g. emulator-5554")
    ap.add_argument("--android-host", default="10.0.2.2", help="this host as the device sees it")
    ap.add_argument("--vphone", metavar="NAME", help="vphone VM to capture iOS Safari in")
    ap.add_argument("--vphone-host-ip", help="this host as the VM sees it (default: en0, bridge100)")
    ap.add_argument(
        "--vphone-install-ca", action="store_true", help="trust the kage CA in the VM (once per VM)"
    )
    ap.add_argument("--ca-port", type=int, default=4480, help="port serving the CA to older VMs")
    args = ap.parse_args()
    if args.remote and (args.android or args.vphone):
        ap.error("--android/--vphone need a local run")
    if args.vphone_install_ca and not args.vphone:
        ap.error("--vphone-install-ca needs --vphone")
    # A timeout or kill still runs the cleanups (keychain trust, browsers, remote oracle).
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    captures = run_remote(args) if args.remote else run_local(args)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ids = []
    for f in sorted(captures.glob("*.json")):
        shutil.copy(f, out / f.name)
        ids.append(f.stem)
    shutil.rmtree(captures.parent, ignore_errors=True)
    if args.vphone_install_ca:
        return 0
    if not ids:
        print("no profile captured", file=sys.stderr)
        return 1
    summary(out, ids)
    return 0


if __name__ == "__main__":
    sys.exit(main())
