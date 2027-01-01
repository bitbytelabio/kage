import type { APIRoute } from "astro";
import fs from "node:fs";
import path from "node:path";
import { BASE_PATH, GUIDE_ORDER, REPO_URL, SITE_URL, absolutizeGuideMarkdown } from "../lib/guide";
import { rewriteGuideHref } from "../plugins/remark-guide-links.mjs";

export const GET: APIRoute = () => {
  const guideDir = path.resolve(process.cwd(), "..", "docs", "guide");
  const sections: string[] = [
    "# Kage — Full Guide Reference",
    "",
    `Source: ${REPO_URL} (docs/guide/)`,
    `Site: ${SITE_URL}${BASE_PATH}/guide/`,
    "",
  ];

  for (const item of GUIDE_ORDER) {
    const fullPath = path.join(guideDir, item.file);
    if (!fs.existsSync(fullPath)) continue;
    const raw = fs.readFileSync(fullPath, "utf8").trim();
    const rewritten = absolutizeGuideMarkdown(raw, item.file, rewriteGuideHref);
    sections.push(`---\n\n<!-- source: docs/guide/${item.file} | url: ${SITE_URL}${item.href} -->\n\n${rewritten}\n`);
  }

  return new Response(sections.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
