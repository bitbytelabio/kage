/** Writes the static adaptive monochrome SVG mark from the geometry source. */
import { resolve } from "node:path";
import { MARK_PATHS, MARK_SIZE, PALETTE } from "../src/mark/geometry";

const paths = MARK_PATHS.map((d) => `  <path class="kage-ink" d="${d}" />`).join("\n");

const mark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${MARK_SIZE} ${MARK_SIZE}">
  <title>KAGE</title>
  <style>
    .kage-ink { fill: ${PALETTE.ground}; }
    @media (prefers-color-scheme: dark) {
      .kage-ink { fill: ${PALETTE.ink}; }
    }
  </style>
${paths}
</svg>
`;

const markPath = resolve(import.meta.dir, "../../assets/brand/kage-mark.svg");
await Bun.write(markPath, mark);
console.log(`wrote ${markPath}`);
