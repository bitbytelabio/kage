import type { APIRoute } from "astro";
import { BASE_PATH, GUIDE_ORDER, INSTALL_CMD, REPO_URL, SITE_URL } from "../lib/guide";
import media from "../generated/media.json";

export const GET: APIRoute = () => {
  const lines = [
    "# Kage",
    "",
    "> Kage (影) is an open-source intercepting proxy and web security toolkit in Rust, built for security engineers and their coding agents on macOS and Linux. Desktop app, CLI with NDJSON output and exit codes 0-9, stdio MCP server, 52 active scanner checks, Intruder, OAST, browser profiles with vault-synced passkeys, browser-exact TLS/HTTP2/QUIC/HTTP3 fingerprints, and Verus-proved security logic.",
    "",
    `Current workspace version: v${media.version}. License: Apache-2.0.`,
    "",
    "## Quick start",
    "",
    `- Install CLI (macOS Apple silicon / Linux glibc): \`${INSTALL_CMD}\``,
    "- macOS desktop app: `brew install --cask bitbytelabio/tap/kage-desktop`",
    `- Linux desktop app: \`${INSTALL_CMD} -s -- --ui\``,
    "- Install agent skill: `kage skill install --target claude` (or `omp`, `agents`)",
    "- Start stdio MCP server: `kage mcp --tools lean --approve auto`",
    "",
    "## Guide",
    "",
    ...GUIDE_ORDER.map((g) => `- [${g.title}](${SITE_URL}${g.href}): ${g.summary}`),
    "",
    "## Full documentation",
    "",
    `- [Full guide text (llms-full.txt)](${SITE_URL}${BASE_PATH}/llms-full.txt): Complete Kage guide concatenated in reading order.`,
    "",
    "## Project",
    "",
    `- [Home](${SITE_URL}${BASE_PATH}/)`,
    `- [GitHub repository](${REPO_URL})`,
    `- [Agent skill (SKILL.md)](${REPO_URL}/blob/main/skills/kage/SKILL.md)`,
    `- [Design decisions (DR-1 to DR-19)](${REPO_URL}/blob/main/docs/decisions.md)`,
    `- [Security policy](${REPO_URL}/blob/main/SECURITY.md)`,
    `- [License](${REPO_URL}/blob/main/LICENSE)`,
    `- [NOTICE](${REPO_URL}/blob/main/NOTICE)`,
    "",
  ];
  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
