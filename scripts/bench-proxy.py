#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Benchmark Kage (`kaged` + `kage`) against mitmproxy (`mitmdump -w`).

Measures a fast local Go HTTPS target directly first, then compares Kage and mitmproxy
across alternating runs with disk recording enabled on both and upstream TLS verification
enabled against the same generated test CA:

- Throughput and latency (RPS, p50, p99) for HTTPS 1 KiB unique JSON, 1 MiB repeated
  incompressible binary, and 1 MiB unique incompressible binary at 1 and 64 connections.
- HTTP/2 from the client (`oha --http2`) at 1 and 64 connections for 1 KiB JSON.
- Cold start until the first proxied HTTPS 200 response (warm CA and fresh CA).
- Memory (RSS), disk footprint, and history operations after recording N (default 50,000)
  unique 1 KiB JSON exchanges (`kage ls`, `kage search`, plus sequential `mitmdump -nr`).

Usage:
  uv run scripts/bench-proxy.py --json-out /tmp/kage-bench.json
  uv run scripts/bench-proxy.py --kage /opt/homebrew/bin/kage --kaged /opt/homebrew/bin/kaged
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TARGET_GO_SOURCE = r"""package main

import (
	"crypto/tls"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
)

const (
	smallSize = 1024
	bigSize   = 1024 * 1024
)

var (
	seq          atomic.Uint64
	smallPrefix  = []byte(`{"seq":`)
	smallMiddle  = []byte(`,"tok":"kage-bench-tok-`)
	smallSuffix  = []byte(`","pad":"`)
	bigFixed     []byte
	bigPool      sync.Pool
)

func init() {
	rng := rand.New(rand.NewSource(42))
	bigFixed = make([]byte, bigSize)
	rng.Read(bigFixed)
	bigPool = sync.Pool{
		New: func() any {
			buf := make([]byte, bigSize)
			copy(buf, bigFixed)
			return &buf
		},
	}
}

func format10(dst []byte, n uint64) {
	for i := 9; i >= 0; i-- {
		dst[i] = byte('0' + n%10)
		n /= 10
	}
}

func buildSmall(n uint64) []byte {
	buf := make([]byte, smallSize)
	pos := 0
	pos += copy(buf[pos:], smallPrefix)
	format10(buf[pos:pos+10], n)
	pos += 10
	pos += copy(buf[pos:], smallMiddle)
	format10(buf[pos:pos+10], n)
	pos += 10
	pos += copy(buf[pos:], smallSuffix)
	end := smallSize - 2
	for pos < end {
		buf[pos] = 'a'
		pos++
	}
	buf[end] = '"'
	buf[end+1] = '}'
	return buf
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "usage: %s <cert.pem> <key.pem>\n", os.Args[0])
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "load cert: %v\n", err)
		os.Exit(1)
	}
	smallLen := strconv.Itoa(smallSize)
	bigLen := strconv.Itoa(bigSize)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/1k", func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		body := buildSmall(n)
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Content-Length", smallLen)
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/1m", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Length", bigLen)
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bigFixed)
	})
	mux.HandleFunc("/1m-unique", func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		bp := bigPool.Get().(*[]byte)
		buf := *bp
		for i := 0; i < 8; i++ {
			buf[i] = byte(n >> (uint(i) * 8))
		}
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Length", bigLen)
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf)
		bigPool.Put(bp)
	})

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	srv := &http.Server{Handler: mux}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		_ = srv.Close()
		os.Exit(0)
	}()

	fmt.Printf("LISTEN %d\n", ln.Addr().(*net.TCPAddr).Port)
	_ = os.Stdout.Sync()
	if err := srv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		os.Exit(1)
	}
}
"""

DEFAULT_CASES = [
    "direct",
    "1k-c1",
    "1k-c64",
    "1m-c1",
    "1m-c64",
    "1m-unique-c1",
    "1m-unique-c64",
    "h2-1k-c1",
    "h2-1k-c64",
    "cold-start",
    "cold-start-fresh-ca",
    "history",
]


@dataclass(frozen=True)
class BenchCase:
    name: str
    path: str
    conns: int
    http2: bool
    warmup: int
    duration_override: float | None = None


THROUGHPUT_CASES = [
    BenchCase("1k-c1", "/1k", 1, False, 100),
    BenchCase("1k-c64", "/1k", 64, False, 200),
    BenchCase("1m-c1", "/1m", 1, False, 5),
    BenchCase("1m-c64", "/1m", 64, False, 16),
    BenchCase("1m-unique-c1", "/1m-unique", 1, False, 5),
    BenchCase("1m-unique-c64", "/1m-unique", 64, False, 16),
    BenchCase("h2-1k-c1", "/1k", 1, True, 100),
    BenchCase("h2-1k-c64", "/1k", 64, True, 200),
]

ACTIVE_PIDS: list[subprocess.Popen[Any]] = []


def stop_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        except ProcessLookupError:
            pass
    if proc in ACTIVE_PIDS:
        ACTIVE_PIDS.remove(proc)


def register_proc(proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
    ACTIVE_PIDS.append(proc)
    return proc


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def tree_rss_mib(root_pid: int) -> float:
    """Total RSS in MiB across `root_pid` and any descendant processes."""
    out = subprocess.check_output(
        ["ps", "-axo", "pid=,ppid=,rss="], text=True
    )
    children: dict[int, list[int]] = {}
    rss_kib: dict[int, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        pid, ppid, rss = int(parts[0]), int(parts[1]), int(parts[2])
        children.setdefault(ppid, []).append(pid)
        rss_kib[pid] = rss
    total = 0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        total += rss_kib.get(pid, 0)
        stack.extend(children.get(pid, ()))
    return total / 1024.0


def dir_size_bytes(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            p = Path(root) / name
            try:
                total += p.stat().st_size
            except FileNotFoundError:
                pass
    return total


def cmd_output(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"error: {exc}"


LOAD_WAIT_USED = 0.0


def wait_for_quiet_load(
    label: str, max_load: float, wait_secs: int, skip: bool
) -> dict[str, Any]:
    global LOAD_WAIT_USED
    start = time.monotonic()
    load1, load5, load15 = os.getloadavg()
    remaining = max(0.0, float(wait_secs) - LOAD_WAIT_USED)
    if skip or load1 < max_load or remaining <= 0.0:
        return {
            "load1": round(load1, 2),
            "load5": round(load5, 2),
            "load15": round(load15, 2),
            "waited_secs": 0.0,
            "quiet": load1 < max_load,
        }
    print(
        f"[load] {label}: load1={load1:.2f} >= {max_load:.2f}, waiting up to {remaining:.0f}s (shared budget)",
        file=sys.stderr,
        flush=True,
    )
    min_load = load1
    while time.monotonic() - start < remaining:
        time.sleep(15)
        load1, load5, load15 = os.getloadavg()
        min_load = min(min_load, load1)
        if load1 < max_load:
            waited = time.monotonic() - start
            LOAD_WAIT_USED += waited
            print(
                f"[load] {label}: settled to load1={load1:.2f} after {waited:.0f}s",
                file=sys.stderr,
                flush=True,
            )
            return {
                "load1": round(load1, 2),
                "load5": round(load5, 2),
                "load15": round(load15, 2),
                "waited_secs": round(waited, 1),
                "min_load_seen": round(min_load, 2),
                "quiet": True,
            }
    waited = time.monotonic() - start
    LOAD_WAIT_USED += waited
    print(
        f"[load] {label}: still busy load1={load1:.2f} after {waited:.0f}s; proceeding",
        file=sys.stderr,
        flush=True,
    )
    return {
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        "waited_secs": round(waited, 1),
        "min_load_seen": round(min_load, 2),
        "quiet": False,
    }


def collect_env(
    kage: str, kaged: str, mitmdump_cmd: list[str], oha: str
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "platform": platform.platform(),
        "os": cmd_output(["sw_vers"]) if sys.platform == "darwin" else platform.release(),
        "arch": platform.machine(),
        "python": sys.version.split()[0],
        "kage_path": kage,
        "kaged_path": kaged,
        "mitmdump_cmd": mitmdump_cmd,
        "kage_version": cmd_output([kage, "--version"]),
        "kaged_version": cmd_output([kaged, "--version"]),
        "mitmdump_version": cmd_output([*mitmdump_cmd, "--version"]),
        "oha_version": cmd_output([oha, "--version"]),
        "go_version": cmd_output(["go", "version"]),
        "openssl_version": cmd_output(["openssl", "version"]),
        "load_initial": [round(x, 2) for x in os.getloadavg()],
    }
    if sys.platform == "darwin":
        env["cpu"] = cmd_output(["sysctl", "-n", "machdep.cpu.brand_string"])
        env["cores"] = cmd_output(["sysctl", "-n", "hw.ncpu"])
        mem_bytes = cmd_output(["sysctl", "-n", "hw.memsize"])
        try:
            env["memory_gib"] = round(int(mem_bytes) / (1024**3), 1)
        except ValueError:
            env["memory_gib"] = mem_bytes
    return env


def generate_certs(out_dir: Path) -> tuple[Path, Path, Path]:
    """Generate a test CA and leaf server certificate for 127.0.0.1 / localhost."""
    ca_key = out_dir / "test-ca.key"
    ca_cert = out_dir / "test-ca.pem"
    srv_key = out_dir / "server.key"
    srv_csr = out_dir / "server.csr"
    srv_cert = out_dir / "server.pem"
    ext_file = out_dir / "server.ext"

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert),
            "-days", "2", "-subj", "/CN=Kage Bench Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    ext_file.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_cert), "-days", "2", "-extfile", str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, srv_cert, srv_key


def build_target_server(build_dir: Path) -> Path:
    src = build_dir / "target.go"
    bin_path = build_dir / "bench-target"
    src.write_text(TARGET_GO_SOURCE)
    subprocess.run(["go", "build", "-o", str(bin_path), str(src)], check=True)
    return bin_path


def start_target(bin_path: Path, srv_cert: Path, srv_key: Path) -> tuple[subprocess.Popen[str], int]:
    err_path = bin_path.parent / "target.stderr"
    err_file = err_path.open("w")
    proc = register_proc(
        subprocess.Popen(
            [str(bin_path), str(srv_cert), str(srv_key)],
            stdout=subprocess.PIPE,
            stderr=err_file,
            text=True,
        )
    )
    err_file.close()
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if not line.startswith("LISTEN "):
        err = err_path.read_text(errors="replace") if err_path.exists() else ""
        stop_proc(proc)
        raise RuntimeError(f"target failed to start: {line!r} {err}")
    return proc, int(line.split()[1])


def kage_env(run_dir: Path, state_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["KAGE_DATA"] = str(run_dir / "kage-data")
    env["XDG_STATE_HOME"] = str(state_dir)
    env["XDG_CONFIG_HOME"] = str(run_dir / "config")
    env["XDG_CACHE_HOME"] = str(run_dir / "cache")
    env["XDG_RUNTIME_DIR"] = str(run_dir / "run")
    env.pop("KAGE_REMOTE", None)
    env.pop("KAGE_REMOTE_TOKEN", None)
    env.pop("KAGE_REMOTE_TOKEN_FILE", None)
    return env


def write_kage_config(data_dir: Path, ca_cert: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    ca_escaped = str(ca_cert).replace("\\", "\\\\").replace('"', '\\"')
    (data_dir / "kage.toml").write_text(
        "[net]\n"
        "verify_upstream = true\n"
        f'ca_certs = ["{ca_escaped}"]\n'
    )


def start_kaged(
    kaged: str,
    run_dir: Path,
    state_dir: Path,
    test_ca_copy: Path,
    port: int,
) -> tuple[subprocess.Popen[str], Path, dict[str, str]]:
    data_dir = run_dir / "kage-data"
    write_kage_config(data_dir, test_ca_copy)
    env = kage_env(run_dir, state_dir)
    err_path = run_dir / "kaged.stderr"
    err_file = err_path.open("w")
    proc = register_proc(
        subprocess.Popen(
            [kaged, "--data", str(data_dir), "--listen", f"127.0.0.1:{port}"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=err_file,
            text=True,
        )
    )
    err_file.close()
    deadline = time.monotonic() + 20.0
    ready = False
    while time.monotonic() < deadline:
        if err_path.exists():
            text = err_path.read_text(errors="replace")
            if "KAGED-READY" in text:
                ready = True
                break
        if proc.poll() is not None:
            break
        time.sleep(0.005)
    if not ready:
        err = err_path.read_text(errors="replace") if err_path.exists() else ""
        stop_proc(proc)
        raise RuntimeError(f"kaged failed to become ready: {err[-1000:]}")
    ca_path = state_dir / "kage" / "ca" / "kage-ca-cert.pem"
    if not ca_path.exists():
        stop_proc(proc)
        raise RuntimeError(f"kaged CA missing at {ca_path}")
    return proc, ca_path, env


def wait_port_and_file(host: str, port: int, path: Path, proc: subprocess.Popen[Any], timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        if path.exists() and path.stat().st_size > 0:
            try:
                with socket.create_connection((host, port), timeout=0.1):
                    return
            except OSError:
                pass
        time.sleep(0.005)
    raise RuntimeError(f"timed out waiting for {host}:{port} and {path}")


def start_mitmdump(
    mitmdump_cmd: list[str],
    run_dir: Path,
    conf_dir: Path,
    test_ca_copy: Path,
    port: int,
) -> tuple[subprocess.Popen[str], Path, Path]:
    conf_dir.mkdir(parents=True, exist_ok=True)
    flow_file = run_dir / "flows.mitm"
    err_path = run_dir / "mitmdump.stderr"
    err_file = err_path.open("w")
    proc = register_proc(
        subprocess.Popen(
            [
                *mitmdump_cmd,
                "--listen-host", "127.0.0.1",
                "-p", str(port),
                "-q",
                "--set", "flow_detail=0",
                "--set", f"confdir={conf_dir}",
                "--set", "ssl_insecure=false",
                "--set", f"ssl_verify_upstream_trusted_ca={test_ca_copy}",
                "-w", str(flow_file),
            ],
            stdout=subprocess.DEVNULL,
            stderr=err_file,
            text=True,
        )
    )
    err_file.close()
    ca_path = conf_dir / "mitmproxy-ca-cert.pem"
    try:
        wait_port_and_file("127.0.0.1", port, ca_path, proc)
    except RuntimeError:
        err = err_path.read_text(errors="replace") if err_path.exists() else ""
        stop_proc(proc)
        raise RuntimeError(f"mitmdump failed to become ready: {err[-1000:]}")
    return proc, ca_path, flow_file


def check_http_version(proxy_url: str | None, target_url: str, ca_path: Path, http2: bool) -> str:
    cmd = [
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}:%{http_version}",
        "--cacert", str(ca_path),
    ]
    if http2:
        cmd.append("--http2")
    else:
        cmd.append("--http1.1")
    if proxy_url:
        cmd.extend(["-x", proxy_url])
    cmd.append(target_url)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        raise RuntimeError(f"curl probe failed ({r.returncode}): {r.stderr.strip()}")
    return r.stdout.strip()


def run_oha(
    oha: str,
    url: str,
    ca_path: Path,
    conns: int,
    http2: bool,
    proxy_url: str | None = None,
    duration: float | None = None,
    requests: int | None = None,
    timeout_secs: int = 180,
) -> dict[str, Any]:
    cmd = [
        oha, "--no-tui", "--output-format", "json",
        "-c", str(conns),
        "--cacert", str(ca_path),
    ]
    if http2:
        cmd.append("--http2")
    if proxy_url:
        cmd.extend(["-x", proxy_url])
    if duration is not None:
        cmd.extend(["-z", f"{duration:g}s", "-w"])
    elif requests is not None:
        cmd.extend(["-n", str(requests)])
    else:
        raise ValueError("either duration or requests must be set")
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_secs)
    if r.returncode != 0:
        raise RuntimeError(f"oha failed ({r.returncode}): {r.stderr.strip()[:500]}")
    data = json.loads(r.stdout)
    errs = data.get("errorDistribution") or {}
    statuses = data.get("statusCodeDistribution") or {}
    ok_200 = int(statuses.get("200", 0))
    real_errs = {k: v for k, v in errs.items() if k != "aborted due to deadline"}
    if real_errs or ok_200 == 0:
        raise RuntimeError(
            f"oha returned errors or zero 200s for {url} (proxy={proxy_url}): "
            f"statuses={statuses} errs={errs}"
        )
    summary = data["summary"]
    lat = data["latencyPercentiles"]
    return {
        "rps": round(float(summary["requestsPerSec"]), 2),
        "total_secs": round(float(summary["total"]), 4),
        "ok_200": ok_200,
        "bytes_per_sec": round(float(summary.get("sizePerSec", 0.0)), 1),
        "p50_ms": round(float(lat["p50"]) * 1000.0, 3) if lat.get("p50") is not None else None,
        "p95_ms": round(float(lat["p95"]) * 1000.0, 3) if lat.get("p95") is not None else None,
        "p99_ms": round(float(lat["p99"]) * 1000.0, 3) if lat.get("p99") is not None else None,
    }


def first_proxied_https_request(
    proxy_port: int, target_port: int, ca_path: Path, deadline: float
) -> None:
    """Loop until the proxy serves an HTTPS 200 from the target using `ca_path`."""
    ctx: ssl.SSLContext | None = None
    while time.monotonic() < deadline:
        if ctx is None:
            if not ca_path.exists() or ca_path.stat().st_size == 0:
                time.sleep(0.002)
                continue
            try:
                ctx = ssl.create_default_context(cafile=str(ca_path))
            except (ssl.SSLError, OSError):
                time.sleep(0.002)
                continue
        conn: http.client.HTTPSConnection | None = None
        try:
            conn = http.client.HTTPSConnection(
                "127.0.0.1", proxy_port, context=ctx, timeout=5.0
            )
            conn.set_tunnel("127.0.0.1", target_port)
            conn.request("GET", "/1k")
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 200 and len(body) == 1024:
                return
            raise RuntimeError(f"unexpected cold-start response: {resp.status} len={len(body)}")
        except (OSError, ssl.SSLError, http.client.HTTPException):
            time.sleep(0.002)
        finally:
            if conn is not None:
                conn.close()
    raise RuntimeError(f"cold-start timed out waiting for proxy on 127.0.0.1:{proxy_port}")


def bench_cold_start_kage(
    kaged: str,
    root: Path,
    shared_state: Path | None,
    test_ca: Path,
    target_port: int,
) -> float:
    run_dir = root / f"kage-cold-{free_port()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = shared_state if shared_state is not None else (run_dir / "state")
    ca_copy = run_dir / "test-ca.pem"
    shutil.copy2(test_ca, ca_copy)
    data_dir = run_dir / "kage-data"
    write_kage_config(data_dir, ca_copy)
    port = free_port()
    ca_path = state_dir / "kage" / "ca" / "kage-ca-cert.pem"
    env = kage_env(run_dir, state_dir)

    proc: subprocess.Popen[Any] | None = None
    try:
        t0 = time.perf_counter()
        proc = register_proc(
            subprocess.Popen(
                [kaged, "--data", str(data_dir), "--listen", f"127.0.0.1:{port}"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        first_proxied_https_request(port, target_port, ca_path, time.monotonic() + 30.0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        stop_proc(proc)
        shutil.rmtree(run_dir, ignore_errors=True)
    return round(elapsed_ms, 2)


def bench_cold_start_mitm(
    mitmdump_cmd: list[str],
    root: Path,
    shared_conf: Path | None,
    test_ca: Path,
    target_port: int,
) -> float:
    run_dir = root / f"mitm-cold-{free_port()}"
    run_dir.mkdir(parents=True, exist_ok=True)
    conf_dir = shared_conf if shared_conf is not None else (run_dir / "mitm-conf")
    conf_dir.mkdir(parents=True, exist_ok=True)
    ca_copy = run_dir / "test-ca.pem"
    shutil.copy2(test_ca, ca_copy)
    flow_file = run_dir / "flows.mitm"
    port = free_port()
    ca_path = conf_dir / "mitmproxy-ca-cert.pem"

    proc: subprocess.Popen[Any] | None = None
    try:
        t0 = time.perf_counter()
        proc = register_proc(
            subprocess.Popen(
                [
                    *mitmdump_cmd,
                    "--listen-host", "127.0.0.1",
                    "-p", str(port),
                    "-q",
                    "--set", "flow_detail=0",
                    "--set", f"confdir={conf_dir}",
                    "--set", "ssl_insecure=false",
                    "--set", f"ssl_verify_upstream_trusted_ca={ca_copy}",
                    "-w", str(flow_file),
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        first_proxied_https_request(port, target_port, ca_path, time.monotonic() + 30.0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        stop_proc(proc)
        shutil.rmtree(run_dir, ignore_errors=True)
    return round(elapsed_ms, 2)


def run_cli_timed(cmd: list[str], env: dict[str, str] | None = None) -> tuple[float, str, int]:
    t0 = time.perf_counter()
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return round(elapsed_ms, 2), r.stdout, r.returncode


def bench_history(
    kage: str,
    kaged: str,
    mitmdump_cmd: list[str],
    oha: str,
    root: Path,
    test_ca: Path,
    target_port: int,
    history_n: int,
    args: argparse.Namespace,
) -> dict[str, Any]:
    out: dict[str, Any] = {"n": history_n}
    target_url = f"https://127.0.0.1:{target_port}/1k"

    # Kage 50k history + RSS + ls/search
    load = wait_for_quiet_load("history-kage", args.max_load, args.load_wait_secs, args.skip_load_wait)
    run_dir = root / "hist-kage"
    run_dir.mkdir(parents=True, exist_ok=True)
    ca_copy = run_dir / "test-ca.pem"
    shutil.copy2(test_ca, ca_copy)
    state_dir = run_dir / "state"
    port = free_port()
    proc: subprocess.Popen[str] | None = None
    try:
        proc, ca_path, env = start_kaged(kaged, run_dir, state_dir, ca_copy, port)
        proxy_url = f"http://127.0.0.1:{port}"
        res = run_oha(
            oha, target_url, ca_path, conns=64, http2=False,
            proxy_url=proxy_url, requests=history_n, timeout_secs=600,
        )
        rss_post_load = round(tree_rss_mib(proc.pid), 1)
        disk_post_load = dir_size_bytes(run_dir / "kage-data")

        # First search waits for writer flush + FTS queue drain.
        drain_ms, drain_out, drain_rc = run_cli_timed(
            [kage, "search", "kage-bench-tok", "--limit", "5"], env=env
        )
        if drain_rc != 0:
            raise RuntimeError(f"kage search (drain) failed: {drain_rc}")
        rss_post_drain = round(tree_rss_mib(proc.pid), 1)
        disk_post_drain = dir_size_bytes(run_dir / "kage-data")

        ls_default_runs: list[float] = []
        ls_all_runs: list[float] = []
        ls_no_count_runs: list[float] = []
        search_unique_runs: list[float] = []
        search_common_runs: list[float] = []
        meta_seen: dict[str, Any] = {}
        unique_hits = 0

        # Pick an exact token from the first listed exchange (untimed).
        cached_needle = "kage-bench-tok"
        probe_r = subprocess.run(
            [kage, "ls", "--limit", "1"], env=env, capture_output=True, text=True, timeout=60
        )
        if probe_r.returncode == 0 and probe_r.stdout.strip():
            first_row = json.loads(probe_r.stdout.strip().splitlines()[0])
            first_id = first_row.get("id", "")
            if first_id:
                show_r = subprocess.run(
                    [kage, "show", first_id, "--part", "resp"],
                    env=env, capture_output=True, text=True, timeout=60,
                )
                m = re.search(r"kage-bench-tok-\d{10}", show_r.stdout)
                if m:
                    cached_needle = m.group(0)

        for i in range(args.runs):
            ms, stdout, rc = run_cli_timed([kage, "ls", "--limit", "20"], env=env)
            if rc != 0:
                raise RuntimeError(f"kage ls failed: {rc}")
            ls_default_runs.append(ms)
            if i == 0 and stdout.strip():
                last = json.loads(stdout.strip().splitlines()[-1])
                meta_seen = last.get("meta", {})

            ms, _stdout, rc = run_cli_timed([kage, "ls", "--scope", "all", "--limit", "20"], env=env)
            if rc != 0:
                raise RuntimeError(f"kage ls --scope all failed: {rc}")
            ls_all_runs.append(ms)

            ms, _stdout, rc = run_cli_timed([kage, "ls", "--no-count", "--limit", "20"], env=env)
            if rc != 0:
                raise RuntimeError(f"kage ls --no-count failed: {rc}")
            ls_no_count_runs.append(ms)

            ms, sout, rc = run_cli_timed([kage, "search", cached_needle, "--limit", "20"], env=env)
            if rc != 0:
                raise RuntimeError(f"kage search unique failed: {rc}")
            search_unique_runs.append(ms)
            if i == 0:
                unique_hits = sum(
                    1 for ln in sout.strip().splitlines()
                    if ln.strip() and "meta" not in json.loads(ln)
                )

            ms, _sout, rc = run_cli_timed([kage, "search", "kage-bench-tok", "--limit", "20"], env=env)
            if rc != 0:
                raise RuntimeError(f"kage search common failed: {rc}")
            search_common_runs.append(ms)

        out["kage"] = {
            "load": load,
            "ingest": res,
            "rss_post_load_mib": rss_post_load,
            "rss_post_drain_mib": rss_post_drain,
            "disk_post_load_bytes": disk_post_load,
            "disk_post_drain_bytes": disk_post_drain,
            "ls_meta": meta_seen,
            "search_drain_ms": drain_ms,
            "search_drain_lines": len(drain_out.strip().splitlines()),
            "unique_needle": cached_needle,
            "unique_hits": unique_hits,
            "ls_default_ms": ls_default_runs,
            "ls_all_ms": ls_all_runs,
            "ls_no_count_ms": ls_no_count_runs,
            "search_unique_ms": search_unique_runs,
            "search_common_ms": search_common_runs,
        }
    finally:
        stop_proc(proc)
        shutil.rmtree(run_dir, ignore_errors=True)

    # mitmproxy 50k history + RSS + disk + sequential read back
    load = wait_for_quiet_load("history-mitm", args.max_load, args.load_wait_secs, args.skip_load_wait)
    run_dir = root / "hist-mitm"
    run_dir.mkdir(parents=True, exist_ok=True)
    ca_copy = run_dir / "test-ca.pem"
    shutil.copy2(test_ca, ca_copy)
    conf_dir = run_dir / "mitm-conf"
    port = free_port()
    proc = None
    try:
        proc, ca_path, flow_file = start_mitmdump(mitmdump_cmd, run_dir, conf_dir, ca_copy, port)
        proxy_url = f"http://127.0.0.1:{port}"
        res = run_oha(
            oha, target_url, ca_path, conns=64, http2=False,
            proxy_url=proxy_url, requests=history_n, timeout_secs=600,
        )
        rss_post_load = round(tree_rss_mib(proc.pid), 1)
        # Stop mitmdump so Save.done() flushes the flow file before measuring size / reading back.
        stop_proc(proc)
        proc = None
        disk_bytes = dir_size_bytes(flow_file)
        reread_runs: list[float] = []
        for _ in range(args.runs):
            ms, _out, rc = run_cli_timed(
                [*mitmdump_cmd, "-n", "-q", "--set", "flow_detail=0", "-r", str(flow_file)]
            )
            if rc != 0:
                raise RuntimeError(f"mitmdump -nr failed: {rc}")
            reread_runs.append(ms)
        out["mitmproxy"] = {
            "load": load,
            "ingest": res,
            "rss_post_load_mib": rss_post_load,
            "disk_bytes": disk_bytes,
            "reread_ms": reread_runs,
        }
    finally:
        stop_proc(proc)
        shutil.rmtree(run_dir, ignore_errors=True)
    return out


def stats(vals: list[float]) -> dict[str, float]:
    return {
        "median": round(statistics.median(vals), 3),
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
    }


def summarize_results(results: dict[str, Any]) -> None:
    print("\n=== Summary ===")
    if "direct" in results:
        print("\nDirect target (no proxy):")
        for name, samples in results["direct"].items():
            rps = stats([s["rps"] for s in samples])
            p50 = stats([s["p50_ms"] for s in samples if s["p50_ms"] is not None])
            p99 = stats([s["p99_ms"] for s in samples if s["p99_ms"] is not None])
            print(
                f"  {name:16s}  rps={rps['median']:10.1f} ({rps['min']:.1f}-{rps['max']:.1f})"
                f"  p50={p50['median']:7.2f}ms  p99={p99['median']:7.2f}ms"
            )
    if "cases" in results:
        print("\nProxied cases (median [min-max]):")
        for name, pair in results["cases"].items():
            print(f"  {name}:")
            for tool in ("kage", "mitmproxy"):
                samples = pair.get(tool, [])
                if not samples:
                    continue
                rps = stats([s["rps"] for s in samples])
                p50 = stats([s["p50_ms"] for s in samples if s["p50_ms"] is not None])
                p99 = stats([s["p99_ms"] for s in samples if s["p99_ms"] is not None])
                print(
                    f"    {tool:10s}  rps={rps['median']:10.1f} ({rps['min']:.1f}-{rps['max']:.1f})"
                    f"  p50={p50['median']:7.2f}ms ({p50['min']:.2f}-{p50['max']:.2f})"
                    f"  p99={p99['median']:7.2f}ms ({p99['min']:.2f}-{p99['max']:.2f})"
                )
    for key in ("cold_start", "cold_start_fresh_ca"):
        if key in results:
            print(f"\n{key} (ms):")
            for tool in ("kage", "mitmproxy"):
                vals = [s["ms"] for s in results[key][tool]]
                st = stats(vals)
                print(f"  {tool:10s}  {st['median']:7.1f} ({st['min']:.1f}-{st['max']:.1f})")
    if "history" in results:
        h = results["history"]
        print(f"\nHistory ({h['n']} unique 1 KiB JSON requests):")
        if "kage" in h:
            k = h["kage"]
            print(
                f"  kage      rss_post_load={k['rss_post_load_mib']}MiB  "
                f"rss_post_drain={k['rss_post_drain_mib']}MiB  "
                f"disk={k['disk_post_drain_bytes'] / (1024*1024):.1f}MiB  "
                f"drain+first_search={k['search_drain_ms']}ms"
            )
            for label in ("ls_default_ms", "ls_all_ms", "ls_no_count_ms", "search_unique_ms", "search_common_ms"):
                st = stats(k[label])
                print(f"    {label:18s}  {st['median']:7.1f}ms ({st['min']:.1f}-{st['max']:.1f})")
        if "mitmproxy" in h:
            m = h["mitmproxy"]
            st = stats(m["reread_ms"])
            print(
                f"  mitmproxy rss_post_load={m['rss_post_load_mib']}MiB  "
                f"disk={m['disk_bytes'] / (1024*1024):.1f}MiB  "
                f"reread(-nr)={st['median']:.1f}ms ({st['min']:.1f}-{st['max']:.1f})"
            )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kage", default="target/release/kage")
    ap.add_argument("--kaged", default="target/release/kaged")
    ap.add_argument(
        "--mitmdump",
        default="uvx --python 3.13 --from mitmproxy mitmdump",
        help="Command line to launch mitmdump",
    )
    ap.add_argument("--oha", default="oha")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--history-n", type=int, default=50000)
    ap.add_argument("--max-load", type=float, default=4.0)
    ap.add_argument("--load-wait-secs", type=int, default=1800)
    ap.add_argument("--skip-load-wait", action="store_true")
    ap.add_argument("--cases", default=",".join(DEFAULT_CASES))
    ap.add_argument("--json-out", type=Path, default=None)
    ap.add_argument("--keep-tmp", action="store_true")
    args = ap.parse_args()

    selected = {c.strip() for c in args.cases.split(",") if c.strip()}
    unknown = selected - set(DEFAULT_CASES)
    if unknown:
        print(f"unknown cases: {sorted(unknown)}", file=sys.stderr)
        return 2

    kage = str(Path(args.kage).resolve())
    kaged = str(Path(args.kaged).resolve())
    mitmdump_cmd = shlex.split(args.mitmdump)
    oha = shutil.which(args.oha) or args.oha
    if not Path(kage).exists() or not Path(kaged).exists():
        print(f"missing kage/kaged binary: {kage}, {kaged}", file=sys.stderr)
        return 2
    if not shutil.which(oha):
        print(f"missing oha binary: {args.oha}", file=sys.stderr)
        return 2
    if not shutil.which("go"):
        print("missing go compiler (needed to build local HTTPS target)", file=sys.stderr)
        return 2

    root = Path(tempfile.mkdtemp(prefix="kage-bench-"))
    target_proc: subprocess.Popen[str] | None = None
    try:
        build_dir = root / "target"
        build_dir.mkdir()
        test_ca, srv_cert, srv_key = generate_certs(build_dir)
        target_bin = build_target_server(build_dir)
        target_proc, target_port = start_target(target_bin, srv_cert, srv_key)

        env_info = collect_env(kage, kaged, mitmdump_cmd, oha)
        results: dict[str, Any] = {
            "env": env_info,
            "config": {
                "runs": args.runs,
                "duration_secs": args.duration,
                "history_n": args.history_n,
                "max_load": args.max_load,
                "load_wait_secs": args.load_wait_secs,
                "skip_load_wait": args.skip_load_wait,
                "cases": sorted(selected),
            },
        }
        print(
            f"[env] {env_info.get('cpu', env_info['arch'])} "
            f"({env_info.get('cores', '?')} cores, {env_info.get('memory_gib', '?')} GiB) | "
            f"{env_info['kage_version']} | {env_info['mitmdump_version'].splitlines()[0]} | "
            f"{env_info['oha_version']}",
            file=sys.stderr,
            flush=True,
        )

        # Verify HTTP/2 negotiation on direct target.
        h1_probe = check_http_version(None, f"https://127.0.0.1:{target_port}/1k", test_ca, False)
        h2_probe = check_http_version(None, f"https://127.0.0.1:{target_port}/1k", test_ca, True)
        results["probes"] = {"direct_h1": h1_probe, "direct_h2": h2_probe}
        if not h2_probe.startswith("200:2"):
            print(f"[warn] direct target did not negotiate HTTP/2: {h2_probe}", file=sys.stderr)

        if "direct" in selected:
            direct: dict[str, list[dict[str, Any]]] = {}
            for tc in THROUGHPUT_CASES:
                samples: list[dict[str, Any]] = []
                url = f"https://127.0.0.1:{target_port}{tc.path}"
                for r in range(args.runs):
                    load = wait_for_quiet_load(
                        f"direct-{tc.name}-r{r+1}", args.max_load, args.load_wait_secs, args.skip_load_wait
                    )
                    run_oha(oha, url, test_ca, tc.conns, tc.http2, requests=tc.warmup)
                    res = run_oha(oha, url, test_ca, tc.conns, tc.http2, duration=args.duration)
                    res["load"] = load
                    samples.append(res)
                direct[tc.name] = samples
            results["direct"] = direct

        wanted_tp = [tc for tc in THROUGHPUT_CASES if tc.name in selected]
        if wanted_tp:
            cases_out: dict[str, dict[str, list[dict[str, Any]]]] = {}
            for tc in wanted_tp:
                pair: dict[str, list[dict[str, Any]]] = {"kage": [], "mitmproxy": []}
                url = f"https://127.0.0.1:{target_port}{tc.path}"
                for r in range(args.runs):
                    order = ("kage", "mitmproxy") if r % 2 == 0 else ("mitmproxy", "kage")
                    for tool in order:
                        load = wait_for_quiet_load(
                            f"{tc.name}-{tool}-r{r+1}",
                            args.max_load,
                            args.load_wait_secs,
                            args.skip_load_wait,
                        )
                        run_dir = root / f"tp-{tc.name}-{tool}-r{r}"
                        run_dir.mkdir(parents=True, exist_ok=True)
                        ca_copy = run_dir / "test-ca.pem"
                        shutil.copy2(test_ca, ca_copy)
                        port = free_port()
                        proxy_url = f"http://127.0.0.1:{port}"
                        proc: subprocess.Popen[str] | None = None
                        try:
                            if tool == "kage":
                                proc, ca_path, _env = start_kaged(
                                    kaged, run_dir, run_dir / "state", ca_copy, port
                                )
                            else:
                                proc, ca_path, _ff = start_mitmdump(
                                    mitmdump_cmd, run_dir, run_dir / "mitm-conf", ca_copy, port
                                )
                            if r == 0 and tc.http2:
                                probe = check_http_version(proxy_url, url, ca_path, True)
                                results["probes"][f"{tc.name}_{tool}"] = probe
                                print(f"[probe] {tc.name} {tool}: {probe}", file=sys.stderr, flush=True)
                            run_oha(
                                oha, url, ca_path, tc.conns, tc.http2,
                                proxy_url=proxy_url, requests=tc.warmup,
                            )
                            res = run_oha(
                                oha, url, ca_path, tc.conns, tc.http2,
                                proxy_url=proxy_url, duration=args.duration,
                            )
                            res["load"] = load
                            res["round"] = r + 1
                            res["order_pos"] = order.index(tool)
                            pair[tool].append(res)
                            print(
                                f"[run] {tc.name} r{r+1} {tool}: "
                                f"rps={res['rps']:.1f} p50={res['p50_ms']:.2f}ms "
                                f"p99={res['p99_ms']:.2f}ms load={load['load1']}",
                                file=sys.stderr,
                                flush=True,
                            )
                        finally:
                            stop_proc(proc)
                            shutil.rmtree(run_dir, ignore_errors=True)
                cases_out[tc.name] = pair
            results["cases"] = cases_out

        if "cold-start" in selected:
            warm_kage_state = root / "warm-kage-state"
            warm_mitm_conf = root / "warm-mitm-conf"
            # Pre-generate each proxy's CA once outside timing.
            bench_cold_start_kage(kaged, root, warm_kage_state, test_ca, target_port)
            bench_cold_start_mitm(mitmdump_cmd, root, warm_mitm_conf, test_ca, target_port)
            cs: dict[str, list[dict[str, Any]]] = {"kage": [], "mitmproxy": []}
            for r in range(args.runs):
                order = ("kage", "mitmproxy") if r % 2 == 0 else ("mitmproxy", "kage")
                for tool in order:
                    load = wait_for_quiet_load(
                        f"cold-start-{tool}-r{r+1}",
                        args.max_load,
                        args.load_wait_secs,
                        args.skip_load_wait,
                    )
                    if tool == "kage":
                        ms = bench_cold_start_kage(kaged, root, warm_kage_state, test_ca, target_port)
                    else:
                        ms = bench_cold_start_mitm(mitmdump_cmd, root, warm_mitm_conf, test_ca, target_port)
                    cs[tool].append({"ms": ms, "load": load, "round": r + 1})
                    print(f"[cold] r{r+1} {tool}: {ms:.1f}ms load={load['load1']}", file=sys.stderr, flush=True)
            results["cold_start"] = cs

        if "cold-start-fresh-ca" in selected:
            csf: dict[str, list[dict[str, Any]]] = {"kage": [], "mitmproxy": []}
            for r in range(args.runs):
                order = ("kage", "mitmproxy") if r % 2 == 0 else ("mitmproxy", "kage")
                for tool in order:
                    load = wait_for_quiet_load(
                        f"cold-fresh-ca-{tool}-r{r+1}",
                        args.max_load,
                        args.load_wait_secs,
                        args.skip_load_wait,
                    )
                    if tool == "kage":
                        ms = bench_cold_start_kage(kaged, root, None, test_ca, target_port)
                    else:
                        ms = bench_cold_start_mitm(mitmdump_cmd, root, None, test_ca, target_port)
                    csf[tool].append({"ms": ms, "load": load, "round": r + 1})
                    print(f"[cold-fresh-ca] r{r+1} {tool}: {ms:.1f}ms load={load['load1']}", file=sys.stderr, flush=True)
            results["cold_start_fresh_ca"] = csf

        if "history" in selected:
            results["history"] = bench_history(
                kage, kaged, mitmdump_cmd, oha, root, test_ca, target_port, args.history_n, args
            )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(results, indent=2) + "\n")
            print(f"[out] wrote {args.json_out}", file=sys.stderr)

        summarize_results(results)
        return 0
    finally:
        stop_proc(target_proc)
        for p in list(ACTIVE_PIDS):
            stop_proc(p)
        if not args.keep_tmp:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    def _sig(_signum: int, _frame: Any) -> None:
        for p in list(ACTIVE_PIDS):
            stop_proc(p)
        sys.exit(130)

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    raise SystemExit(main())
