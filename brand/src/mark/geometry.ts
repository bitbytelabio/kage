import { FIERCE_EYES, HEAD, mapPath } from "../art/geometry";

/**
 * Small monochrome mark on a 64-unit grid: the ninja's spiky head with its eyes cut out, so a tinted mark
 * shows its tile through them. Every path is drawn with `fill-rule="evenodd"`.
 */
export const MARK_SIZE = 64;

/** The square of the art grid the mark shows: the head, cut at the neck. */
const CROP = { x: 141, y: 74, size: 232 } as const;

const fit = (d: string) =>
  mapPath(d, (x, y) => [((x - CROP.x) * MARK_SIZE) / CROP.size, ((y - CROP.y) * MARK_SIZE) / CROP.size]);

export const MARK_PATHS = [
  /** Head and hair, with the eyes as holes. */
  [HEAD, ...FIERCE_EYES].map(fit).join(" "),
] as const;
