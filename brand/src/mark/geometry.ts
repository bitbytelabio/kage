/**
 * "Kage" (影, shadow): an architectural 45-degree geometric K monogram split cleanly by a diagonal negative-space
 * intercept slash into three razor-sharp planes — upper blade, severed shadow foot, and intercepted shadow leg.
 * 24-unit Swiss grid, dead-centered at (12, 12), standing flush on y = 22 so it casts a floor shadow with the wordmark.
 */
export const MARK_SIZE = 24;
/** Main upper K blade (stem + upper diagonal arm). */
export const MARK_BLADE = "M6.45 2H9.25V8.6L15.85 2H21.25L3.55 19.7V4.9Z";
/** Lower-right intercepted shadow leg. */
export const MARK_LEG = "M19.55 5.2V8.1L15.2 12.45L20.85 18.1L16.95 22L9.85 14.9Z";
/** Lower-left severed stem shadow foot. */
export const MARK_FOOT = "M9.25 15.5V19.4L6.65 22H2.75Z";

export const MARK_PATHS = [MARK_BLADE, MARK_LEG, MARK_FOOT] as const;

/** Top, bottom, left and right bounds of the mark in mark units. */
export const MARK_TOP = 2;
export const MARK_BASE = 22;
export const MARK_LEFT_EDGE = 2.75;
export const MARK_RIGHT_EDGE = 21.25;

export const PALETTE = {
  /** Cold obsidian ground. */
  ground: "#09090b",
  /** Pure crisp monochrome ink (mark, wordmark, primary highlights). */
  ink: "#fafafa",
  /** Cool steel gray (tagline, metadata, non-error traffic). */
  muted: "#71717a",
  /** Cold stark white/silver accent (影, floor pulse, high-contrast status). */
  accent: "#ffffff",
  /** Secondary silver for subtle status differentiation within strict monochrome. */
  silver: "#d4d4d8",
  /** Cast shadows: pitch black, deeper than ground so they read on the lit floor. */
  shadow: "#020203",
  /** Cool studio moonlight on the wall and floor. */
  lamp: "228 232 240",
} as const;
