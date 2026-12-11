/** Writes the static adaptive monochrome SVG mark from the geometry source. */
import { resolve } from "node:path";
import { MARK_PATHS, MARK_SIZE } from "../src/mark/geometry";
import { PALETTE } from "../src/palette";

const paths = MARK_PATHS.map((d) => `  <path class="kage-ink" fill-rule="evenodd" d="${d}" />`).join("\n");

const mark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${MARK_SIZE} ${MARK_SIZE}">
  <title>KAGE</title>
  <style>
    .kage-ink { fill: ${PALETTE.ink}; }
    @media (prefers-color-scheme: dark) {
      .kage-ink { fill: ${PALETTE.chalk}; }
    }
  </style>
${paths}
</svg>
`;

const markPath = resolve(import.meta.dir, "../../assets/brand/kage-mark.svg");
await Bun.write(markPath, mark);
console.log(`wrote ${markPath}`);
