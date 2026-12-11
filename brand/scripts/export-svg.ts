/** Writes the static SVG mark from the geometry source. */
import { resolve } from "node:path";
import { CHEVRON, CLONES, MARK_SIZE, PALETTE } from "../src/mark/geometry";

const clones = [...CLONES]
  .reverse()
  .map((c) => `  <path d="${CHEVRON}" fill="${PALETTE.accent}" fill-opacity="${c.opacity}" transform="translate(${c.dx} 0)" />`);

const mark = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${MARK_SIZE} ${MARK_SIZE}">
  <title>KAGE</title>
${clones.join("\n")}
  <path d="${CHEVRON}" fill="${PALETTE.ink}" />
</svg>
`;

const markPath = resolve(import.meta.dir, "../../assets/brand/kage-mark.svg");
await Bun.write(markPath, mark);
console.log(`wrote ${markPath}`);
