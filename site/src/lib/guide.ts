export const SITE_URL = "https://bitbytelabio.github.io";
export const BASE_PATH = "/kage";
export const REPO_URL = "https://github.com/bitbytelabio/kage";
export const INSTALL_CMD =
  "curl -fsSL https://raw.githubusercontent.com/bitbytelabio/kage/main/install.sh | sh";

export interface GuideMeta {
  id: string;
  slug: string;
  href: string;
  file: string;
  title: string;
  summary: string;
}

/** Sidebar order matching docs/guide/README.md. */
export const GUIDE_ORDER: GuideMeta[] = [
  {
    id: "README",
    slug: "",
    href: `${BASE_PATH}/guide/`,
    file: "README.md",
    title: "Overview",
    summary: "Reference documentation index for kage, kaged, and kage-desktop.",
  },
  {
    id: "install",
    slug: "install",
    href: `${BASE_PATH}/guide/install/`,
    file: "install.md",
    title: "Install & build",
    summary: "Release binaries, Homebrew, install.sh flags, and building from source.",
  },
  {
    id: "proxy",
    slug: "proxy",
    href: `${BASE_PATH}/guide/proxy/`,
    file: "proxy.md",
    title: "Proxy & network",
    summary: "Listeners, CA trust, upstream proxies, WireGuard, HTTP/3, DNS, and transparent mode.",
  },
  {
    id: "traffic",
    slug: "traffic",
    href: `${BASE_PATH}/guide/traffic/`,
    file: "traffic.md",
    title: "Traffic & rewriting",
    summary: "History, query language, Repeater, groups, wire vs original views, Intercept, rewrite rules, hooks, and WebSockets.",
  },
  {
    id: "testing",
    slug: "testing",
    href: `${BASE_PATH}/guide/testing/`,
    file: "testing.md",
    title: "Testing & APIs",
    summary: "Intruder, Sequencer, crawl, active scan, reports, OAST, authz matrix, gRPC, GraphQL, and browser profiles.",
  },
  {
    id: "agents",
    slug: "agents",
    href: `${BASE_PATH}/guide/agents/`,
    file: "agents.md",
    title: "Agent CLI & MCP",
    summary: "NDJSON contract, exit codes, kage env, exec, watch, scope, audit log, kage mcp, and remote daemons.",
  },
  {
    id: "projects",
    slug: "projects",
    href: `${BASE_PATH}/guide/projects/`,
    file: "projects.md",
    title: "Projects & sharing",
    summary: "Data directories, desktop/CLI sharing (@NAME, @gui), .kpack packs, links, environments, and daemon control.",
  },
  {
    id: "fingerprints",
    slug: "fingerprints",
    href: `${BASE_PATH}/guide/fingerprints/`,
    file: "fingerprints.md",
    title: "Browser fingerprints",
    summary: "TLS, HTTP/2, QUIC, and HTTP/3 mirroring, embedded browser profiles, and kage fp.",
  },
  {
    id: "compare",
    slug: "compare",
    href: `${BASE_PATH}/guide/compare/`,
    file: "compare.md",
    title: "Comparison",
    summary: "Feature comparison with Burp Suite, Caido, and mitmproxy, with sources.",
  },
  {
    id: "performance",
    slug: "performance",
    href: `${BASE_PATH}/guide/performance/`,
    file: "performance.md",
    title: "Performance",
    summary: "HTTPS benchmarks of Kage and mitmproxy, and how to repeat them.",
  },
  {
    id: "architecture",
    slug: "architecture",
    href: `${BASE_PATH}/guide/architecture/`,
    file: "architecture.md",
    title: "Architecture & proofs",
    summary: "Workspace crates, design decisions, and Verus formal proofs.",
  },
];

export function guideMetaFor(id: string): GuideMeta {
  return (
    GUIDE_ORDER.find((g) => g.id === id) ?? {
      id,
      slug: id,
      href: `${BASE_PATH}/guide/${id}/`,
      file: `${id}.md`,
      title: id,
      summary: "",
    }
  );
}

/** Rewrite markdown links inside plain text (for llms-full.txt) to absolute URLs. */
export function absolutizeGuideMarkdown(md: string, file: string, rewriteHref: (href: string, fp: string) => string): string {
  return md.replace(/\]\(([^)\s]+)\)/g, (full, href: string) => {
    const rewritten = rewriteHref(href, `docs/guide/${file}`);
    if (rewritten.startsWith(`${BASE_PATH}/`)) {
      return `](${SITE_URL}${rewritten})`;
    }
    return `](${rewritten})`;
  });
}
