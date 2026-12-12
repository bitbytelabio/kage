/**
 * Badge art on a 512×512 grid: a black ink silhouette of a spiky-haired ninja with white eyes, a white
 * collar and a white scarf blown to the right, rising out of a rough ink ground under splatter. Original
 * geometry.
 */
export const ART_SIZE = 512;

/** Head with spiky hair, face and neck. */
export const HEAD =
  "M196 210 L168 198 L192 184 L160 158 L198 160 L182 118 L218 140 L222 90 L248 130 L268 76 L280 128 L312 94 L308 142 L346 130 L324 166 L354 176 L324 190 L342 214 L316 214 L316 240 C312 270 296 290 278 300 L278 324 L234 324 L234 300 C216 290 200 270 198 240 Z";
/** Shoulders and torso down into the ground. */
export const TORSO =
  "M234 316 L278 316 L286 340 C322 346 354 356 374 372 C390 400 394 440 398 512 L114 512 C118 440 122 400 138 372 C158 356 190 346 226 340 Z";
/** White collar flaps and the chest opening. */
export const COLLAR = [
  "M228 340 L200 354 L236 398 L250 364 Z",
  "M284 340 L312 354 L276 398 L262 364 Z",
  "M244 404 L256 430 L268 404 L272 474 L240 474 Z",
] as const;
/** Scarf tail from the neck, blown right; drawn inside a wave transform around `SCARF_PIVOT`. */
export const SCARF =
  "M280 318 C318 312 360 298 414 266 C404 290 376 312 346 326 C366 324 388 326 404 318 C390 336 356 344 322 340 C306 338 292 338 282 336 Z";
export const SCARF_PIVOT = { x: 282, y: 326 } as const;
export const EYES = [
  "M224 206 C234 194 250 198 252 214 C244 228 228 224 224 206 Z",
  "M288 206 C278 194 262 198 260 214 C268 228 284 224 288 206 Z",
] as const;
export const EYE_PIVOT = { x: 256, y: 212 } as const;

const round = (v: number) => Math.round(v * 10) / 10;

/** `d` with every point moved by `f`; for paths of absolute M/L/C/Z commands, whose numbers are all x y pairs. */
export function mapPath(d: string, f: (x: number, y: number) => [number, number]): string {
  return d.replace(/(-?\d+(?:\.\d+)?) (-?\d+(?:\.\d+)?)/g, (_, x: string, y: string) => {
    const [nx, ny] = f(Number(x), Number(y));
    return `${round(nx)} ${round(ny)}`;
  });
}

/**
 * Narrowed, angry eyes for the small marks: a straight brow line sloping down to the nose, so the face reads
 * fierce at icon and title-bar sizes. Mirrored around `EYE_PIVOT.x`.
 */
const FIERCE_EYE = "M206 192 L250 214 C246 232 224 238 212 224 C206 216 204 204 206 192 Z";
export const FIERCE_EYES = [FIERCE_EYE, mapPath(FIERCE_EYE, (x, y) => [2 * EYE_PIVOT.x - x, y])] as const;

/** Deterministic pseudo-random numbers in [0, 1) (mulberry32). */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** A rough ink ground from x0 to x1: its top edge follows `top(x)` with brush jitter; closed at `bottom`. */
export function inkGround(x0: number, x1: number, bottom: number, top: (x: number) => number, seed: number): string {
  const r = rng(seed);
  const pts: string[] = [];
  for (let x = x0; x <= x1; x += 6) {
    const jag = (r() - 0.5) * 7 + (r() < 0.05 ? -r() * 9 : 0);
    pts.push(`${x} ${(top(x) + jag).toFixed(1)}`);
  }
  return `M${x0} ${bottom} L${pts.join(" L")} L${x1} ${bottom} Z`;
}

export type Splat = { x: number; y: number; r: number };

/** Ink splatter: `n` blots in the box, each with a ring of satellite drops. */
export function splatter(seed: number, n: number, box: { x: number; y: number; w: number; h: number }): Splat[] {
  const r = rng(seed);
  const out: Splat[] = [];
  for (let i = 0; i < n; i++) {
    const x = box.x + r() * box.w;
    const y = box.y + r() * box.h;
    const big = r() < 0.3;
    const rad = big ? 7 + r() * 9 : 1.5 + r() * 4;
    out.push({ x, y, r: rad });
    const drops = big ? 5 + Math.floor(r() * 5) : Math.floor(r() * 3);
    for (let k = 0; k < drops; k++) {
      const a = r() * 2 * Math.PI;
      const d = rad * (1.4 + r() * 2.2);
      out.push({ x: x + d * Math.cos(a), y: y + d * Math.sin(a), r: 0.8 + r() * rad * 0.25 });
    }
  }
  return out;
}

/** Logo ground: rising to the right, as a brush stroke would. */
export const LOGO_GROUND = inkGround(-10, 522, 522, (x) => 452 - 46 * (x / 512), 7);
/** Splatter in the logo: black on the paper, red drops on the ground. */
export const LOGO_SPLATS = [
  ...splatter(11, 5, { x: 40, y: 250, w: 90, h: 150 }),
  ...splatter(12, 5, { x: 384, y: 230, w: 90, h: 160 }),
];
export const LOGO_DROPS = splatter(13, 6, { x: 150, y: 440, w: 230, h: 60 });

/** App icon on its own 512 grid: the ninja's bust, scaled up on a red rounded tile, under splatter. */
export const ICON = {
  rx: 112,
  /** Places the art grid's head and shoulders on the icon grid. */
  bust: "translate(256 280) scale(1.45) translate(-257 -215)",
  splats: [...splatter(21, 3, { x: 410, y: 150, w: 70, h: 170 }), ...splatter(22, 2, { x: 36, y: 290, w: 60, h: 110 })],
} as const;
