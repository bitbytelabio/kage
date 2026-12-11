/**
 * "Kage bunshin" (shadow clone): a request chevron moving right, trailed by two shadow clones, the copies kage
 * keeps of every exchange. 24-unit grid; each chevron is the same filled polygon with flat ends, so the mark
 * stands on a baseline (y 20) and casts a shadow like the wordmark.
 */
export const MARK_SIZE = 24;
export const CHEVRON = "M10.9 4H15.1L23.1 12L15.1 20H10.9L18.9 12Z";
/** Top and bottom of the chevron, mark units. */
export const CHEVRON_TOP = 4;
export const CHEVRON_BASE = 20;
/** Left end of the farthest clone, mark units. */
export const INK_LEFT = 0.9;
/** Horizontal offset and opacity of each shadow clone, nearest first. */
export const CLONES = [
  { dx: -5, opacity: 0.75 },
  { dx: -10, opacity: 0.38 },
] as const;

export const PALETTE = {
  ground: "#0b0b0e",
  ink: "#ecebe6",
  muted: "#8b8e96",
  /** Vermilion of a hanko seal: the clones, 影 and error statuses. */
  accent: "#ff5a3c",
  /** Cast shadows: darker than the ground, so they read on the lit floor. */
  shadow: "#020203",
  /** Warm lamp light on the wall and floor. */
  lamp: "255 230 200",
} as const;
