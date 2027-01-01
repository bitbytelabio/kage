import { defineConfig } from "astro/config";
import { unified } from "@astrojs/markdown-remark";
import { remarkGuideLinks } from "./src/plugins/remark-guide-links.mjs";
import { rehypeHeadingAnchors } from "./src/plugins/rehype-heading-anchors.mjs";

export default defineConfig({
  site: "https://bitbytelabio.github.io",
  base: "/kage",
  output: "static",
  trailingSlash: "always",
  build: {
    inlineStylesheets: "never",
  },
  markdown: {
    processor: unified({
      remarkPlugins: [remarkGuideLinks],
      rehypePlugins: [rehypeHeadingAnchors],
      shikiConfig: {
        theme: "github-dark-default",
        wrap: false,
      },
    }),
  },
});
