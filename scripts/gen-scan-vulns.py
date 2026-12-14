#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Generates the kage-scan vulnerable-version scripts from ZAP's data files.

  vulnjs.rhai      retire.js jsrepository.json (ZAP retire add-on): version extractors for script
                   URLs, file names and file contents, and the known-vulnerable ranges per library.
  vulnserver.rhai  ZAP pscanrules apache/nginx/php-known-vulnerabilities.json: affected ranges.

Usage:
  uv run scripts/gen-scan-vulns.py [--ref .ref/zap-extensions] [--out crates/kage-scan/scripts] [--solo]

Paths are relative to the repo root. retire.js patterns are JavaScript regexes; each is converted
to Rust regex syntax (non-capturing groups except the version, literal braces escaped) or skipped
when it needs backreferences or lookarounds. Patterns are packed into alternation chunks that
stay under kage-hook's 1 KiB pattern and 1 MiB compiled-size limits; --solo puts one pattern per
chunk to find a pattern that breaks a chunk. Output is deterministic: rerunning on the same data
gives byte-identical files.
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RETIRE = "addOns/retire/src/main/resources/org/zaproxy/addon/retire/resources/jsrepository.json"
ADVISORIES = "addOns/pscanrules/src/main/resources/org/zaproxy/zap/extension/pscanrules/resources/{}-known-vulnerabilities.json"
PRODUCTS = ["apache", "nginx", "php"]

# (library, raw retire pattern) pairs to leave out: they convert but break a chunk.
SKIP: set[tuple[str, str]] = set()

VERSION = "(§§version§§)"
VERSION_RE = r"([0-9][0-9a-z._\-]+?)"
VERSION_GREEDY = r"([0-9][0-9a-z._\-]+)"
VERSION_END = r"(?:[^0-9a-z._\-]|$)"
OPTIONAL_GROUP = re.compile(r"\(\?:[^()|]*\)\?")
FIXED_LITERAL = re.compile(r"\.?(?:\\[^dDwWSbBpP]|[^\\.\[\]()|?*+{}^$])(?![?*]|\{0)")
MAX_PATTERN = 1000
MAX_BOUND = 500
CHUNK_COST = 1000
SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}
RANK = {"high": 3, "medium": 2, "low": 1}
KINDS = [("uri", "uri_chunks"), ("filename", "filename_chunks"), ("filecontent", "content_chunks")]
REPETITION = re.compile(r"(?<!\\)\{([0-9]+)(?:,([0-9]*))?\}")


def rs(s: str) -> str:
    """A Rhai string literal."""
    out = ['"']
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def bounds(p: str) -> list[int]:
    """Upper bounds of the counted repetitions in a converted pattern (`{n,}` counts as n)."""
    return [int(hi) if hi else int(lo) for lo, hi in REPETITION.findall(p)]


def lazy_ok(rest: str) -> bool:
    """Whether a lazy version group followed by `rest` still captures the whole version.

    True when, after optional groups such as `(?:\\.min)?`, a mandatory literal follows (possibly
    after one `.` wildcard, as in `(?:.min)?.js`): the lazy
    group then grows until that literal matches, and stops before suffixes like `.min.js` that a
    greedy group would swallow. Wildcards, classes, groups or optional literals let the lazy group
    stop after one character, so those get the greedy form.
    """
    while m := OPTIONAL_GROUP.match(rest):
        rest = rest[m.end() :]
    return FIXED_LITERAL.match(rest) is not None


def convert(lib: str, p: str) -> tuple[str | None, str]:
    """A retire.js pattern as a Rust regex with one capture group (the version), or a skip reason."""
    if re.search(r"\\[1-9]", p):
        return None, "backreference"
    if any(x in p for x in ("(?=", "(?!", "(?<=", "(?<!")):
        return None, "lookaround"
    if p.count("§§version§§") != 1 or p.count(VERSION) != 1:
        return None, "no single version group"
    if (lib, p) in SKIP:
        return None, "skip list"
    out = []
    i, n = 0, len(p)
    while i < n:
        ch = p[i]
        if ch == "\\":
            nxt = p[i + 1] if i + 1 < n else ""
            out.append(" " if nxt == " " else ch + nxt)
            i += 2
        elif ch == "[":
            j = i + 1
            buf = "["
            if j < n and p[j] == "^":
                buf += "^"
                j += 1
            if j < n and p[j] == "]":
                buf += "\\]"
                j += 1
            while j < n and p[j] != "]":
                if p[j] == "\\":
                    nxt = p[j + 1] if j + 1 < n else ""
                    buf += " " if nxt == " " else "\\" + nxt
                    j += 2
                else:
                    buf += p[j]
                    j += 1
            out.append(buf + "]")
            i = j + 1
        elif p.startswith(VERSION, i):
            out.append(VERSION_RE)
            i += len(VERSION)
        elif ch == "(":
            named = re.match(r"\(\?P?<[A-Za-z_][A-Za-z0-9_]*>", p[i:])
            if named:
                out.append("(?:")
                i += named.end()
            elif i + 1 < n and p[i + 1] == "?":
                out.append("(")
                i += 1
            else:
                out.append("(?:")
                i += 1
        elif ch == "{":
            rep = re.match(r"\{[0-9]+(?:,[0-9]*)?\}", p[i:])
            if rep:
                out.append(rep.group())
                i += rep.end()
            else:
                out.append("\\{")
                i += 1
        elif ch == "}":
            out.append("\\}")
            i += 1
        else:
            out.append(ch)
            i += 1
    r = "".join(out)
    head, rest = r.split(VERSION_RE, 1)
    if rest == "":
        r += VERSION_END
    elif not lazy_ok(rest):
        r = head + VERSION_GREEDY + rest
    if any(b > MAX_BOUND for b in bounds(r)):
        return None, "repetition bound over 500"
    if len(r) > MAX_PATTERN:
        return None, "longer than 1000 bytes"
    try:
        re.compile(r)
    except re.error as e:
        return None, f"does not compile: {e}"
    return r, ""


def chunks(patterns: list[tuple[str, str]], solo: bool, per_lib: bool) -> list[tuple[str, list[str]]]:
    """Packs (lib, pattern) into alternations: one capture group per pattern, in order.

    An alternation reports one match per position, so libraries packed together can hide each
    other; `per_lib` keeps each library in its own chunks (file contents bundle several
    libraries, while one script URL or file name names one).
    """
    out: list[tuple[str, list[str]]] = []
    parts: list[str] = []
    libs: list[str] = []
    size = cost = 0
    for lib, p in patterns:
        part = f"(?:{p})"
        c = sum(bounds(p))
        full = size + 1 + len(part) > MAX_PATTERN or cost + c > CHUNK_COST
        if parts and (solo or full or (per_lib and lib != libs[-1])):
            out.append(("|".join(parts), libs))
            parts, libs, size, cost = [], [], 0, 0
        size += len(part) + (1 if parts else 0)
        cost += c
        parts.append(part)
        libs.append(lib)
    if parts:
        out.append(("|".join(parts), libs))
    return out


def order(entries: list[dict]) -> list[dict]:
    """By first id descending, then (stable) by severity, most severe first."""
    entries.sort(key=lambda e: e["ids"][0] if e["ids"] else "", reverse=True)
    entries.sort(key=lambda e: RANK[e["sev"]], reverse=True)
    return entries


def js_vulns(records: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str], dict] = {}
    for v in records:
        key = (v.get("atOrAbove") or "", v["below"])
        sev = SEVERITY.get(v.get("severity") or "", "medium")
        g = groups.setdefault(key, {"range": key, "sev": sev, "ids": [], "count": 0})
        if RANK[sev] > RANK[g["sev"]]:
            g["sev"] = sev
        ident = v.get("identifiers", {})
        ids = list(ident.get("CVE") or [])
        if not ids and ident.get("githubID"):
            ids = [ident["githubID"]]
        if not ids and ident.get("summary"):
            ids = [ident["summary"][:60]]
        for i in ids:
            if i not in g["ids"]:
                g["ids"].append(i)
        g["count"] += 1
    return order(list(groups.values()))


def server_vulns(records: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str, bool], dict] = {}
    for v in records:
        sev = SEVERITY.get(v.get("severity") or "", "medium")
        for a in v["affected"]:
            key = (a.get("introduced") or "0", a.get("fixed") or "", bool(a.get("assumed", False)))
            g = groups.setdefault(key, {"range": key, "sev": sev, "ids": [], "count": 0})
            if RANK[sev] > RANK[g["sev"]]:
                g["sev"] = sev
            if v["cve"] not in g["ids"]:
                g["ids"].append(v["cve"])
            g["count"] += 1
    return order(list(groups.values()))


COMMON = r"""fn comparable(s) { if s == "" { 0 } else if regex_is_match(`^[0-9]{1,9}$`, s) { parse_int(s) } else { s } }
// retire.js isAtOrAbove: split on . and -, numbers numerically, a number outranks a string.
fn at_or_above(a, b) {
    let x = a; x.replace("-", "."); let xs = x.split(".");
    let y = b; y.replace("-", "."); let ys = y.split(".");
    let n = if xs.len() > ys.len() { xs.len() } else { ys.len() };
    for i in 0..n {
        let p = comparable(if i < xs.len() { xs[i] } else { "" });
        let q = comparable(if i < ys.len() { ys[i] } else { "" });
        if type_of(p) != type_of(q) { return type_of(p) == "i64"; }
        if p > q { return true; }
        if p < q { return false; }
    }
    true
}
fn sev_rank(s) { if s == "high" { 3 } else if s == "medium" { 2 } else { 1 } }
"""

JS_HEAD = r"""// Vulnerable JavaScript libraries (retire.js data, ZAP 10003 / Burp "Vulnerable JavaScript
// dependency"): versions from script URLs, file names and file contents, matched against
// known-vulnerable ranges. Generated by scripts/gen-scan-vulns.py from
// {source};
// regenerate, do not edit by hand.
fn rules() {{
    [
        #{{ id: "vuln.js_library", name: "Vulnerable JavaScript dependency", severity: "low", confidence: "firm",
           background: "The page uses a JavaScript library version with publicly known vulnerabilities (retire.js database). Attackers can exploit them in the browser, for example XSS through unsafe HTML parsing or prototype pollution.",
           remediation: "Upgrade the library to a fixed version, or remove it if unused.",
           cwe: [1104, 1395], references: ["https://cwe.mitre.org/data/definitions/1104.html", "https://retirejs.github.io/retire.js/", "https://www.zaproxy.org/docs/alerts/10003/", "https://portswigger.net/kb/issues/00500080_vulnerable-javascript-dependency"] }},
    ]
}}
fn is_html(ex) {{
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
}}
fn is_javascript(ex) {{
    let ct = ex.content_type.to_lower();
    let path = ex.url.split("?")[0].split("#")[0];
    ct.contains("javascript") || ct.contains("ecmascript") || path.ends_with(".js")
}}
fn file_of(u) {{
    let segs = u.split("?")[0].split("#")[0].split("/");
    segs[segs.len() - 1]
}}
fn version_of(raw) {{
    let v = regex_find(`^[0-9][0-9a-z._-]*[0-9a-z]`, raw);
    if type_of(v) == "string" {{ v }} else {{ raw }}
}}
"""

JS_TAIL = r"""// Library versions found by `chunks` in `text`: #{ lib, version, text }, at most `limit`.
fn find_hits(chunks, text, limit) {
    let out = [];
    if text == "" { return out; }
    for c in chunks {
        for m in regex_find_all(c.re, text) {
            let rows = regex_captures_all(c.re, m);
            if rows.is_empty() { continue; }
            let row = rows[0];
            for i in 1..row.len() {
                if type_of(row[i]) == "string" {
                    out.push(#{ lib: c.libs[i - 1], version: version_of(row[i]), text: m });
                    break;
                }
            }
            if out.len() >= limit { return out; }
        }
    }
    out
}
fn scan(ex) {
    let srcs = [];
    let content = "";
    let src_part = "response";
    if is_javascript(ex) {
        srcs.push(ex.url);
        content = ex.resp_body;
        src_part = "request";
    } else if is_html(ex) {
        let n = 0;
        for c in regex_captures_all(`(?i)<script\b[^>]*\bsrc\s*=\s*["']?([^"'\s>]+)`, ex.resp_body) {
            n += 1;
            if n > 100 { break; }
            srcs.push(c[1]);
        }
    } else {
        return [];
    }
    let uri = uri_chunks();
    let fname = filename_chunks();
    let hits = [];
    for s in srcs {
        for h in find_hits(uri, s, 5) { h.part = src_part; hits.push(h); }
        for h in find_hits(fname, file_of(s), 5) { h.part = src_part; hits.push(h); }
    }
    if content != "" {
        for h in find_hits(content_chunks(), content, 20) { h.part = "response"; hits.push(h); }
    }
    let out = [];
    let seen = [];
    for h in hits {
        let key = h.lib + "@" + h.version;
        if seen.contains(key) { continue; }
        seen.push(key);
        let v = h.version;
        let n = 0;
        let sev = "";
        let ids = [];
        for e in vulns(h.lib) {
            if (e[0] == "" || at_or_above(v, e[0])) && !at_or_above(v, e[1]) {
                n += e[4];
                if sev == "" || sev_rank(e[2]) > sev_rank(sev) { sev = e[2]; }
                for id in e[3].split(", ") {
                    if ids.len() < 3 && !ids.contains(id) { ids.push(id); }
                }
            }
        }
        if n == 0 { continue; }
        let noun = if n == 1 { " known vulnerability" } else { " known vulnerabilities" };
        let evidence = "";
        for id in ids { if evidence != "" { evidence += ", "; } evidence += id; }
        if n > ids.len() { evidence += " (+" + (n - ids.len()) + " more)"; }
        out.push(#{ rule: "vuln.js_library", severity: sev, title: h.lib + " " + v + " has " + n + noun, evidence: evidence, dedup_key: key, marker: h.text, marker_part: h.part });
    }
    out
}
"""

SERVER_HEAD = r"""// Server software versions with known vulnerabilities (ZAP 20020): Apache HTTP Server, nginx and
// PHP versions from Server/X-Powered-By. Generated by scripts/gen-scan-vulns.py from ZAP's
// *-known-vulnerabilities.json; regenerate, do not edit by hand.
{sources}fn rules() {{
    [
        #{{ id: "vuln.server_version", name: "Server software version with known vulnerabilities", severity: "medium", confidence: "firm",
           background: "A response header reports an Apache HTTP Server, nginx or PHP version that published advisories list as vulnerable. Distributions often backport fixes without changing the version, so a distro-packaged version may already be patched.",
           remediation: "Upgrade to a fixed release (or confirm the distribution package carries the fixes) and remove version details from Server and X-Powered-By.",
           cwe: [1104, 1395], references: ["https://www.zaproxy.org/docs/alerts/20020/", "https://httpd.apache.org/security/vulnerabilities_24.html", "https://nginx.org/en/security_advisories.html", "https://github.com/php/php-src/security/advisories"] }},
    ]
}}
"""

SERVER_TAIL = r"""fn scan(ex) {
    let out = [];
    let seen = [];
    let products = [
        #{ key: "apache", name: "Apache HTTP Server", re: `(?i)(?:^|[^A-Za-z0-9_-])(Apache/([0-9]{1,6}(?:\.[0-9]{1,6}){0,2}))` },
        #{ key: "nginx", name: "nginx", re: `(?i)(?:^|[^A-Za-z0-9_-])(nginx/([0-9]{1,6}(?:\.[0-9]{1,6}){0,2}))` },
        #{ key: "php", name: "PHP", re: `(?i)(?:^|[^A-Za-z0-9_-])(PHP/([0-9]{1,6}(?:\.[0-9]{1,6}){0,2}))` },
    ];
    for h in ["Server", "X-Powered-By"] {
        for v in header_values(ex.resp_head, h) {
            let distro = regex_is_match(`(?i)\b(?:Debian|Ubuntu|Raspbian|Red ?Hat|RHEL|CentOS|Fedora|Rocky|Alma(?:Linux)?|Oracle|SUSE|openSUSE|SLES|Amazon|Gentoo|Mageia|Mint|FreeBSD|OpenBSD|NetBSD)\b|ubuntu|deb[0-9]|el[0-9]|fc[0-9]|mga|alpine`, v);
            for p in products {
                if seen.contains(p.key) { continue; }
                let c = regex_captures_all(p.re, v);
                if c.is_empty() { continue; }
                let ver = c[0][2];
                if !regex_is_match(`^[0-9]+\.[0-9]+\.[0-9]+$`, ver) { continue; }
                seen.push(p.key);
                let n = 0;
                let sev = "";
                let ids = [];
                let all_assumed = true;
                for e in advisories(p.key) {
                    if at_or_above(ver, e[0]) && (e[1] == "" || !at_or_above(ver, e[1])) {
                        n += e[5];
                        if !e[2] { all_assumed = false; }
                        if sev == "" || sev_rank(e[3]) > sev_rank(sev) { sev = e[3]; }
                        for id in e[4].split(", ") {
                            if ids.len() < 3 && !ids.contains(id) { ids.push(id); }
                        }
                    }
                }
                if n == 0 { continue; }
                let confidence = if distro || all_assumed { "tentative" } else { "firm" };
                let noun = if n == 1 { " known vulnerability" } else { " known vulnerabilities" };
                let evidence = "";
                for id in ids { if evidence != "" { evidence += ", "; } evidence += id; }
                if n > ids.len() { evidence += " (+" + (n - ids.len()) + " more)"; }
                out.push(#{ rule: "vuln.server_version", severity: sev, confidence: confidence, title: p.name + " " + ver + " has " + n + noun, evidence: evidence, dedup_key: p.key + "@" + ver, marker: c[0][1] });
            }
        }
    }
    out
}
"""


def rel(p: Path) -> str:
    try:
        return p.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return p.as_posix()


def load(path: Path) -> dict:
    if not path.is_file():
        print(f"missing input: {path}", file=sys.stderr)
        sys.exit(1)
    return json.loads(path.read_text(encoding="utf-8"))


def js_entry(e: dict) -> str:
    lo, hi = e["range"]
    return f'[{rs(lo)}, {rs(hi)}, {rs(e["sev"])}, {rs(", ".join(e["ids"][:3]))}, {e["count"]}]'


def server_entry(e: dict) -> str:
    lo, hi, assumed = e["range"]
    flag = "true" if assumed else "false"
    return f'[{rs(lo)}, {rs(hi)}, {flag}, {rs(e["sev"])}, {rs(", ".join(e["ids"][:3]))}, {e["count"]}]'


def switch_fn(name: str, arg: str, arms: list[tuple[str, list[str]]]) -> str:
    lines = [f"fn {name}({arg}) {{", f"    switch {arg} {{"]
    for key, entries in arms:
        lines.append(f"        {rs(key)} => [")
        lines.extend(f"            {x}," for x in entries)
        lines.append("        ],")
    lines.append("        _ => [],")
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def gen_js(repo: dict, source: str, solo: bool) -> tuple[str, dict[str, int]]:
    by_kind: dict[str, list[tuple[str, str]]] = {k: [] for k, _ in KINDS}
    for lib in sorted(repo):
        if lib in ("dont check", "retire-example"):
            continue
        ext = repo[lib].get("extractors", {})
        for kind, _ in KINDS:
            for raw in ext.get(kind, []):
                p, why = convert(lib, raw)
                if p is None:
                    print(f"skip {lib} {kind} {why}")
                    continue
                if kind == "filename":
                    if p.startswith("/") and "/" not in p[1:]:
                        p = "^" + p[1:]
                    elif "/" in p:
                        by_kind["uri"].append((lib, p))
                        continue
                by_kind[kind].append((lib, p))
    parts = [JS_HEAD.format(source=source), COMMON]
    counts = {}
    for kind, fn in KINDS:
        cs = chunks(by_kind[kind], solo, kind == "filecontent")
        counts[kind] = len(cs)
        body = [f"fn {fn}() {{", "    ["]
        for r, libs in cs:
            body.append(f"        #{{ re: {rs(r)}, libs: [{', '.join(rs(x) for x in libs)}] }},")
        body.append("    ]")
        body.append("}")
        parts.append("\n".join(body) + "\n")
    arms = []
    for lib in sorted(repo):
        if lib in ("dont check", "retire-example"):
            continue
        entries = js_vulns(repo[lib].get("vulnerabilities", []))
        if entries:
            arms.append((lib, [js_entry(e) for e in entries]))
    parts.append(switch_fn("vulns", "lib", arms))
    parts.append(JS_TAIL)
    return "".join(parts), counts


def gen_server(data: dict[str, tuple[dict, str]]) -> str:
    sources = "".join(f"// {src} (lastUpdated {d.get('lastUpdated', '?')})\n" for d, src in data.values())
    arms = [(k, [server_entry(e) for e in server_vulns(data[k][0]["vulnerabilities"])]) for k in PRODUCTS]
    return SERVER_HEAD.format(sources=sources) + COMMON + switch_fn("advisories", "product", arms) + SERVER_TAIL


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", default=".ref/zap-extensions", help="zap-extensions checkout")
    ap.add_argument("--out", default="crates/kage-scan/scripts", help="output directory")
    ap.add_argument("--solo", action="store_true", help="one pattern per chunk (diagnosis only)")
    args = ap.parse_args()
    ref = ROOT / args.ref
    out = ROOT / args.out
    retire = ref / RETIRE
    advisories = {k: ref / ADVISORIES.format(k) for k in PRODUCTS}
    repo = load(retire)
    data = {k: (load(p), rel(p)) for k, p in advisories.items()}

    js, counts = gen_js(repo, rel(retire), args.solo)
    server = gen_server(data)
    for name, text in (("vulnjs.rhai", js), ("vulnserver.rhai", server)):
        path = out / name
        path.write_text(text, encoding="utf-8")
        print(f"{rel(path)}: {len(text.encode('utf-8'))} bytes")
    print("chunks: " + ", ".join(f"{k} {n}" for k, n in counts.items()))


if __name__ == "__main__":
    main()
