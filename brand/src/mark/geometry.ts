/**
 * Small monochrome mark on a 64-unit grid: the kasa hat and two eye slits under the brim, as in the app
 * icon. Every path is drawn with `fill-rule="evenodd"`.
 */
export const MARK_SIZE = 64;

export const MARK_PATHS = [
  /** Hat cone and brim. */
  "M32 6 L62 38 Q32 46 2 38 Z",
  /** Eye slits under the brim. */
  "M14 46 L29 50 L28 54 L15 50.5 Z M50 46 L35 50 L36 54 L49 50.5 Z",
] as const;
