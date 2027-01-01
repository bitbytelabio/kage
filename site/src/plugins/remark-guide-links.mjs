import path from "node:path";

const SITE_BASE = "/kage";
const REPO_BLOB = "https://github.com/bitbytelabio/kage/blob/main";

export function rewriteGuideHref(rawHref, filePath) {
  if (!rawHref) return rawHref;
  if (
    rawHref.startsWith("#") ||
    rawHref.startsWith("mailto:") ||
    rawHref.startsWith("http://") ||
    rawHref.startsWith("https://") ||
    rawHref.startsWith("data:")
  ) {
    return rawHref;
  }

  const hashIdx = rawHref.indexOf("#");
  const pathPart = hashIdx === -1 ? rawHref : rawHref.slice(0, hashIdx);
  const hashPart = hashIdx === -1 ? "" : rawHref.slice(hashIdx);
  if (!pathPart) return rawHref;

  const currentRepoDir = "docs/guide";
  const resolved = path.posix.normalize(path.posix.join(currentRepoDir, pathPart));

  // Stay inside the rendered guide when linking to sibling .md files.
  if (resolved.startsWith("docs/guide/") && resolved.endsWith(".md")) {
    const file = resolved.slice("docs/guide/".length);
    if (file === "README.md") {
      return `${SITE_BASE}/guide/${hashPart}`;
    }
    const slug = file.slice(0, -".md".length);
    return `${SITE_BASE}/guide/${slug}/${hashPart}`;
  }

  // Links leaving docs/guide/ resolve directly to GitHub.
  const clean = resolved.replace(/^\.\//, "");
  return `${REPO_BLOB}/${clean}${hashPart}`;
}

export function remarkGuideLinks() {
  return (tree, file) => {
    const filePath = file?.path ?? file?.history?.[0] ?? "";
    // Only rewrite links in docs/guide/*.md files.
    const normalized = String(filePath).replaceAll("\\", "/");
    if (!normalized.includes("/docs/guide/")) return;

    const visit = (node) => {
      if (!node || typeof node !== "object") return;
      if (node.type === "link" && typeof node.url === "string") {
        node.url = rewriteGuideHref(node.url, normalized);
      }
      if (Array.isArray(node.children)) {
        for (const child of node.children) visit(child);
      }
    };
    visit(tree);
  };
}
