/** Rows as `kage ls` lists them (id, method, status, URL): the traffic the wordmark's shadow keeps. */
export const ROWS = [
  ["1796880000-0000002a", "GET", "200", "api.shop.example/v1/orders?page=2"],
  ["1796880000-0000002b", "POST", "201", "api.shop.example/v1/cart/items"],
  ["1796880000-0000002c", "GET", "304", "cdn.shop.example/app.4f1c.js"],
  ["1796880000-0000002d", "POST", "401", "auth.shop.example/oauth/token"],
  ["1796880000-0000002e", "PUT", "200", "api.shop.example/v1/users/me"],
  ["1796880000-0000002f", "GET", "101", "ws.shop.example/live?topic=orders"],
  ["1796880000-00000030", "POST", "200", "api.shop.example/graphql"],
  ["1796880000-00000031", "DELETE", "403", "api.shop.example/v1/orders/2"],
  ["1796880000-00000032", "GET", "200", "api.shop.example/v1/orders/2/invoice"],
  ["1796880000-00000033", "POST", "500", "api.shop.example/v1/checkout"],
  ["1796880000-00000034", "GET", "302", "shop.example/account/login"],
  ["1796880000-00000035", "PATCH", "204", "api.shop.example/v1/cart"],
] as const;

export type TrafficRow = (typeof ROWS)[number];

/** Byte lengths matching the demo `kage ls --fields id,m,url,s,len` rows. */
const DEMO_LENS: Record<string, number> = {
  "1796880000-0000002a": 412,
  "1796880000-0000002b": 128,
  "1796880000-0000002d": 94,
  "1796880000-00000033": 267,
};

/** Subset of `ROWS` featured in the demo capture and desktop-sync scenes. */
export const DEMO_ROWS = [ROWS[0], ROWS[1], ROWS[3], ROWS[9]] as const;

/** Formats a traffic row as `kage ls --fields id,m,url,s,len` NDJSON. */
export function formatLsJson(row: TrafficRow): string {
  const [id, m, status, path] = row;
  const len = DEMO_LENS[id] ?? 180;
  return JSON.stringify({ id, m, url: `https://${path}`, s: Number(status), len });
}

/** Exact CLI snippets and documented outputs used across `Demo` and `DemoGif`. */
export const DEMO_DATA = {
  hook: "The intercepting proxy for you and your agent",
  socialTag: "The intercepting proxy\nfor you and your agent",
  syncHeadline: "One project. Two pairs of hands.",
  installCmd: "curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh",
  brewCmd: "brew install --cask bitbytelabio/tap/kage-desktop",
  repoUrl: "github.com/bitbytelabio/kage",
  capture: {
    envCmd: 'eval "$(kage env)"',
    curlCmd: "curl -s https://api.shop.example/v1/orders?page=2 > /dev/null",
    lsCmd: "kage ls --fields id,m,url,s,len",
    meta: '{"meta":{"total":4,"hidden":0,"scope":"in"}}',
  },
  guiLs: {
    cmd: "kage --data @gui ls --status 5xx --fields id,m,url,s,len",
    row: formatLsJson(ROWS[9]),
    meta: '{"meta":{"total":1,"hidden":0,"scope":"in"}}',
  },
  diff: {
    cmd: "kage send 1796880000-0000002a --set-header 'X-Test: 1' --diff 1796880000-0000002a",
    baseId: "1796880000-0000002a",
    replayId: "1796880000-00000036",
    url: "https://api.shop.example/v1/orders?page=2",
    status: 200,
    len: 412,
    ms: 14,
    sim: 0.75,
    changed: ['$.x_test="1"', "$.x_test=null"] as const,
  },
  intruder: {
    startCmd: "kage job start intruder --from 1796880000-00000033 --example race-single-packet-attack",
    startOut: '{"job":"kage://job/1","state":"running"}',
    rowsCmd: "kage job rows 1 --sort anomaly --limit 20",
    rows: [
      { n: 1, words: "race-1", status: 200, len: 92, ms: 11, anomaly: 2.4, reasons: ["status", "length"] },
      { n: 2, words: "race-2", status: 200, len: 92, ms: 11, anomaly: 2.4, reasons: ["status", "length"] },
      { n: 3, words: "race-3", status: 409, len: 44, ms: 11, anomaly: 0, reasons: [] },
    ],
  },
  browser: {
    openCmd: "kage browser open alice https://app.example --headed",
    openOut: '{"url":"https://app.example/login","title":"Sign in","loaded":true,"headless":false}',
    watchCmd: "kage watch --lines",
    event: "KAGE-EVENT passkey kage://acct/alice/passkey/pk_01 registered in browser profile alice rp=app.example seq=14",
  },
  pillars: [
    {
      index: "01",
      title: "Browser-exact fingerprints",
      detail: "TLS, HTTP/2, QUIC & HTTP/3 replay  ·  11 embedded profiles",
    },
    {
      index: "02",
      title: "Decisions proved with Verus",
      detail: "5 proof-checked crates  ·  scripts/verus.sh (--no-cheating)",
    },
    {
      index: "03",
      title: "Apache-2.0",
      detail: "Open source  ·  macOS & Linux",
    },
  ],
} as const;
