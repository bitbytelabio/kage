import { Defs, Grain } from "./art/defs";
import { inkGround, splatter } from "./art/geometry";
import { ART_FINAL, type ArtState, MascotArt } from "./art/mascot";
import { Wordmark } from "./art/wordmark";
import { cjkFont, monoFont, tagFont } from "./fonts";
import { PALETTE } from "./palette";
import { ROWS } from "./traffic";

/** Scene size; the 16:9 intro letterboxes it by under 1%. */
export const WIDTH = 1376;
export const HEIGHT = 768;

const ROW_LEAD = 24;
const ROW_COUNT = 8;
/** Scroll after which the rows repeat exactly (for seamless loops). */
export const SCROLL_PERIOD = ROWS.length * ROW_LEAD;

/** Captured traffic panel on the ink ground. */
const ROWS_BOX = { x: 790, y: 590, w: 560, h: 170 } as const;

/** Ink ground rising to the right, under the traffic rows. */
const GROUND = inkGround(-10, WIDTH + 10, HEIGHT + 10, (x) => 700 - 190 * (x / WIDTH), 5);
/** Black blots on the paper and red drops on the ground. */
const SPLATS = [
  ...splatter(31, 6, { x: 40, y: 260, w: 150, h: 260 }),
  ...splatter(32, 5, { x: 560, y: 220, w: 150, h: 260 }),
  ...splatter(33, 4, { x: 1180, y: 60, w: 160, h: 120 }),
];
const DROPS = splatter(34, 7, { x: 120, y: 700, w: 520, h: 60 });

export type SceneState = {
  art: ArtState;
  /** Ink ground rising in, 0–1. */
  ground: number;
  /** Splatter bursting in, 0–1. */
  splat: number;
  /** Wordmark slam, 0 = not yet in, 1 = landed. */
  word: number;
  /** Opacity of 影 and the tagline. */
  title: number;
  /** Opacity of the traffic rows. */
  traffic: number;
  /** Traffic rows scrolled, px. */
  scroll: number;
};

export const SCENE_FINAL: SceneState = { art: ART_FINAL, ground: 1, splat: 1, word: 1, title: 1, traffic: 1, scroll: 0 };

/** Renders scrolling monospace traffic rows from `ROWS` at configurable coordinates and font size. */
export function TrafficRows(props: {
  x: number;
  y: number;
  lead?: number;
  count?: number;
  scroll?: number;
  fontSize?: number;
  colOffsets?: [number, number, number];
  rows?: readonly (readonly [string, string, string, string])[];
  opacity?: number;
  clipPath?: string;
  mask?: string;
}) {
  const lead = props.lead ?? ROW_LEAD;
  const count = props.count ?? ROW_COUNT;
  const scroll = props.scroll ?? 0;
  const fontSize = props.fontSize ?? 14;
  const [mOff, sOff, uOff] = props.colOffsets ?? [180, 250, 292];
  const rows = props.rows ?? ROWS;
  const first = Math.floor(scroll / lead);

  return (
    <g opacity={props.opacity ?? 0.85} clipPath={props.clipPath} mask={props.mask}>
      {Array.from({ length: count }, (_, i) => {
        const [id, method, status, url] = rows[(first + i) % rows.length];
        const rowY = props.y + i * lead - (scroll % lead);
        return (
          <text key={first + i} y={rowY} fontFamily={monoFont} fontSize={fontSize}>
            <tspan x={props.x} fill={PALETTE.dim}>
              {id}
            </tspan>
            <tspan x={props.x + mOff} fill={PALETTE.chalk}>
              {method}
            </tspan>
            <tspan x={props.x + sOff} fill={Number(status) >= 400 ? PALETTE.blood : PALETTE.muted}>
              {status}
            </tspan>
            <tspan x={props.x + uOff} fill={PALETTE.muted}>
              {url}
            </tspan>
          </text>
        );
      })}
    </g>
  );
}

/** Ink ninja on red paper on the left; brush "Kage", 影 and tagline on the right over scrolling traffic. */
/** `grain: false` skips the paper grain (it re-dithers every GIF frame and bloats the file). */
export function Scene(props: { s: SceneState; grain?: boolean }) {
  const s = props.s;
  return (
    <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} width="100%" height="100%" style={{ position: "absolute", inset: 0 }}>
      <Defs />
      <clipPath id="kage-rows-clip">
        <rect x={ROWS_BOX.x} y={ROWS_BOX.y} width={ROWS_BOX.w} height={ROWS_BOX.h} />
      </clipPath>
      <mask id="kage-rows-mask" maskUnits="userSpaceOnUse" x={ROWS_BOX.x} y={ROWS_BOX.y} width={ROWS_BOX.w} height={ROWS_BOX.h}>
        <rect x={ROWS_BOX.x} y={ROWS_BOX.y} width={ROWS_BOX.w} height={ROWS_BOX.h} fill="url(#kage-rows-fade)" />
      </mask>
      <rect width={WIDTH} height={HEIGHT} fill="url(#kage-paper)" />

      <g filter="url(#kage-rough)">
        {SPLATS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r * s.splat} fill={PALETTE.ink} />
        ))}
      </g>

      <g transform="translate(150 60) scale(1.38)">
        <MascotArt s={s.art} />
      </g>

      <g transform={`translate(0 ${(1 - s.ground) * 240})`} filter="url(#kage-rough)">
        <path d={GROUND} fill={PALETTE.ink} />
        {DROPS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r * s.splat} fill={PALETTE.paper} />
        ))}
      </g>

      <g opacity={s.title}>
        <text x={830} y={182} fill={PALETTE.ink} fontFamily={cjkFont} fontSize={76}>
          影
        </text>
        <text
          x={924}
          y={166}
          fill={PALETTE.tag}
          fontFamily={tagFont}
          fontSize={32}
          letterSpacing="0.04em"
          textLength={400}
          lengthAdjust="spacing"
        >
          HTTP capture &amp; testing toolkit
        </text>
      </g>

      <Wordmark cx={1060} baseline={420} size={250} width={540} rotate={-4} slam={s.word} />

      <TrafficRows x={800} y={618} scroll={s.scroll} opacity={0.85 * s.traffic} clipPath="url(#kage-rows-clip)" mask="url(#kage-rows-mask)" />

      {props.grain === false ? null : <Grain width={WIDTH} height={HEIGHT} />}
    </svg>
  );
}
