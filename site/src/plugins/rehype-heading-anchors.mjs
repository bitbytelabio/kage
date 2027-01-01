function textOf(node) {
  if (!node) return "";
  if (typeof node.value === "string") return node.value;
  if (Array.isArray(node.children)) return node.children.map(textOf).join("");
  return "";
}

function slugify(text) {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s-]/gu, "")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}

export function rehypeHeadingAnchors() {
  return (tree) => {
    const counts = new Map();

    const visit = (node) => {
      if (!node || typeof node !== "object") return;
      if (
        node.type === "element" &&
        (node.tagName === "h2" || node.tagName === "h3" || node.tagName === "h4")
      ) {
        const headingText = textOf(node).trim();
        let id = node.properties?.id;
        if (!id && headingText) {
          const base = slugify(headingText) || "section";
          const seen = counts.get(base) ?? 0;
          counts.set(base, seen + 1);
          id = seen === 0 ? base : `${base}-${seen}`;
          node.properties = { ...node.properties, id };
        }
        if (id && Array.isArray(node.children)) {
          const already = node.children.some(
            (c) => c.type === "element" && c.properties?.className?.includes?.("heading-anchor"),
          );
          if (!already) {
            node.children.push({
              type: "element",
              tagName: "a",
              properties: {
                href: `#${id}`,
                className: ["heading-anchor"],
                ariaLabel: `Link to section: ${headingText || id}`,
              },
              children: [{ type: "text", value: "#" }],
            });
          }
        }
      }
      if (Array.isArray(node.children)) {
        for (let i = 0; i < node.children.length; i++) {
          const child = node.children[i];
          if (child?.type === "element" && child.tagName === "table") {
            node.children[i] = {
              type: "element",
              tagName: "div",
              properties: { className: ["table-scroll"] },
              children: [child],
            };
          } else {
            visit(child);
          }
        }
      }
    };
    visit(tree);
  };
}
