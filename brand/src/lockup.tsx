import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { useDelayRender } from "remotion";
import { cjkFont, fontsReady, monoFont, wordFont } from "./fonts";
import { MARK_BASE, MARK_LEFT_EDGE, MARK_RIGHT_EDGE, MARK_TOP, PALETTE } from "./mark/geometry";
import { markPieces, type MarkProgress, MarkShapes } from "./mark/mark";
import { ROWS } from "./traffic";

/** Scene size; the 16:9 intro letterboxes it by under 1%. */
export const WIDTH = 1376;
export const HEIGHT = 768;

const WORD = "KAGE";
const FLOOR = 474;
const TEXT_X = 560;
const WORD_SIZE = 236;
/** Archivo Narrow 700 cap height, em (optically flush with KAGE cap line). */
const CAP = 0.722;
const TITLE_Y = 238;
/** Tagline start after 影; the tagline is spread to end flush with the wordmark. */
const TAGLINE_INDENT = 86;
/** Mark units to px: the K-Shadow monogram stands on the floor, as tall as the capitals. */
const MARK_UNIT = (CAP * WORD_SIZE) / (MARK_BASE - MARK_TOP);
const MARK_LEFT = TEXT_X - 96 - MARK_RIGHT_EDGE * MARK_UNIT;
const MARK_TOP_Y = FLOOR - MARK_BASE * MARK_UNIT;
const markAt = `translate(${MARK_LEFT} ${MARK_TOP_Y}) scale(${MARK_UNIT})`;
const ROW_LEAD = 15;
const ROW_SIZE = 11.5;
/** Length of the packet trail on the floor line. */
const PULSE = 140;
const ROW_COUNT = 10;
/** Scroll after which the rows repeat exactly (for seamless loops). */
export const SCROLL_PERIOD = ROWS.length * ROW_LEAD;
/** Width of one column of rows: id, method, status and the longest URL. */
const ROW_WIDTH = 520;

export type LockupState = {
  /** Per letter, 0 = still under the floor, 1 = standing on it. */
  rise: number[];
  /** Lean of the cast shadow, degrees (negative: toward the left, lamp on the right). */
  skew: number;
  /** Shadow length as a fraction of the letter height. */
  length: number;
  /** Traffic rows scrolled through the shadow, px. */
  scroll: number;
  mark?: MarkProgress;
  /** Opacity of 影 and the tagline. */
  title: number;
  /** Opacity of the lit floor and its line. */
  floor: number;
  /** A packet running along the floor line, 0 = its left end, 1 = its right end; omitted = none. */
  pulse?: number;
};

export const FINAL: LockupState = { rise: [1, 1, 1, 1], skew: -42, length: 0.85, scroll: 0, title: 1, floor: 1 };

/** Mark, 影 / tagline and the KAGE wordmark standing on a lit floor, its cast shadow full of captured traffic. */
export function Lockup(props: { state: LockupState }) {
  const s = props.state;
  const word = useRef<SVGTextElement>(null);
  const [wordRight, setWordRight] = useState<number | null>(null);
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Measuring the lockup"));

  useLayoutEffect(() => {
    fontsReady()
      .then(() => {
        const w = word.current?.getBBox();
        if (!w) throw new Error("wordmark not mounted");
        setWordRight(w.x + w.width);
        continueRender(handle);
      })
      .catch(cancelRender);
  }, [handle, continueRender, cancelRender]);

  // Centre the ink: from the mark's left edge to the wordmark's right edge (the tagline is justified to it).
  const inkLeft = MARK_LEFT + MARK_LEFT_EDGE * MARK_UNIT;
  const right = wordRight ?? TEXT_X + 520;
  const shift = (WIDTH - inkLeft - right) / 2;

  const capPx = CAP * WORD_SIZE;
  const reach = capPx * s.length;
  const ys = s.rise.map((r) => FLOOR + (1 - r) * capPx * 1.08).join(" ");
  const flip = `translate(0 ${FLOOR}) skewX(${s.skew}) scale(1 ${-s.length}) translate(0 ${-FLOOR})`;
  const lean = `translate(0 ${FLOOR}) skewX(${s.skew}) translate(0 ${-FLOOR})`;
  const inkCx = (inkLeft + right) / 2;

  const wordText = (extra: { ref?: typeof word; transform?: string; fill?: string }): ReactNode => (
    <text
      ref={extra.ref}
      x={TEXT_X}
      y={ys}
      transform={extra.transform}
      fill={extra.fill ?? PALETTE.ink}
      style={{ fontFamily: wordFont, fontWeight: 700, fontSize: WORD_SIZE, letterSpacing: "0.04em" }}
    >
      {WORD}
    </text>
  );

  const first = Math.floor(s.scroll / ROW_LEAD);
  // Columns of rows side by side across the whole shadow, each column a different stretch of the history.
  const columns = Math.ceil((right - inkLeft + 120) / ROW_WIDTH);
  const rows = Array.from({ length: ROW_COUNT }, (_, i) =>
    Array.from({ length: columns }, (_, col) => {
      const [id, method, status, url] = ROWS[(first + i + col * 5) % ROWS.length];
      const y = FLOOR + 11 + i * ROW_LEAD - (s.scroll % ROW_LEAD);
      const x = inkLeft - 40 + col * ROW_WIDTH;
      return (
        <text key={`${first + i}-${col}`} y={y} style={{ fontFamily: monoFont, fontSize: ROW_SIZE }}>
          <tspan x={x} fill={PALETTE.muted}>
            {id}
          </tspan>
          <tspan x={x + 150} fill={PALETTE.ink}>
            {method}
          </tspan>
          <tspan x={x + 206} fill={Number(status) >= 400 ? PALETTE.ink : PALETTE.muted}>
            {status}
          </tspan>
          <tspan x={x + 240} fill={PALETTE.muted}>
            {url}
          </tspan>
        </text>
      );
    }),
  );

  return (
    <svg
      width="100%"
      height="100%"
      viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
      style={{ position: "absolute", inset: 0, overflow: "visible" }}
    >
      <defs>
        <radialGradient id="kage-floor-light">
          <stop offset="0" stopColor={`rgb(${PALETTE.lamp})`} stopOpacity={0.26} />
          <stop offset="1" stopColor={`rgb(${PALETTE.lamp})`} stopOpacity={0} />
        </radialGradient>
        <linearGradient id="kage-pulse" x1={0} x2={1}>
          <stop offset="0" stopColor={PALETTE.accent} stopOpacity={0} />
          <stop offset="1" stopColor={PALETTE.accent} stopOpacity={1} />
        </linearGradient>
        <linearGradient id="kage-floor-line" x1={0} x2={1}>
          <stop offset="0" stopColor={PALETTE.ink} stopOpacity={0} />
          <stop offset="0.2" stopColor={PALETTE.ink} stopOpacity={0.16} />
          <stop offset="0.8" stopColor={PALETTE.ink} stopOpacity={0.16} />
          <stop offset="1" stopColor={PALETTE.ink} stopOpacity={0} />
        </linearGradient>
        <linearGradient id="kage-shadow-fade" gradientUnits="userSpaceOnUse" x1={0} y1={FLOOR} x2={0} y2={FLOOR + reach + 6}>
          <stop offset="0" stopColor="#fff" stopOpacity={1} />
          <stop offset="0.35" stopColor="#fff" stopOpacity={0.85} />
          <stop offset="1" stopColor="#fff" stopOpacity={0} />
        </linearGradient>
        <mask id="kage-shadow-mask" maskUnits="userSpaceOnUse" x={0} y={FLOOR} width={WIDTH} height={HEIGHT - FLOOR}>
          <rect x={0} y={FLOOR} width={WIDTH} height={HEIGHT - FLOOR} fill="url(#kage-shadow-fade)" />
        </mask>
        <clipPath id="kage-shadow-shape">
          {wordText({ transform: flip })}
          {markPieces(s.mark).map((p, i) =>
            p.opacity > 0 ? <path key={i} d={p.d} transform={`${flip} ${markAt} translate(${p.dx} ${p.dy})`} /> : null,
          )}
        </clipPath>
        <clipPath id="kage-above-floor">
          <rect x={-WIDTH} y={-HEIGHT} width={WIDTH * 3} height={HEIGHT + FLOOR} />
        </clipPath>
        <filter id="kage-soft" x="-10%" y="-10%" width="120%" height="140%">
          <feGaussianBlur stdDeviation={1.1} />
        </filter>
      </defs>

      <g transform={`translate(${shift} 0)`}>
        <g opacity={s.floor}>
          <ellipse
            cx={inkCx + 70}
            cy={FLOOR + 40}
            rx={(right - inkLeft) * 0.62}
            ry={150}
            fill="url(#kage-floor-light)"
          />
          <rect x={inkLeft - 140} y={FLOOR - 0.5} width={right - inkLeft + 280} height={1} fill="url(#kage-floor-line)" />
          {s.pulse === undefined ? null : (
            <rect
              x={inkLeft - 140 + s.pulse * (right - inkLeft + 280) - PULSE}
              y={FLOOR - 1}
              width={PULSE}
              height={2}
              fill="url(#kage-pulse)"
              opacity={Math.sin(Math.PI * s.pulse)}
            />
          )}
        </g>

        <g mask="url(#kage-shadow-mask)">
          <g clipPath="url(#kage-shadow-shape)">
            <rect x={0} y={FLOOR} width={WIDTH} height={HEIGHT - FLOOR} fill={PALETTE.shadow} opacity={0.92} filter="url(#kage-soft)" />
            <g transform={lean} opacity={0.55}>
              {rows}
            </g>
          </g>
        </g>

        <MarkShapes progress={s.mark} transform={markAt} />

        <g opacity={s.title}>
          <text x={TEXT_X} y={TITLE_Y} fill={PALETTE.silver} style={{ fontFamily: cjkFont, fontSize: 64 }}>
            影
          </text>
          <text
            x={TEXT_X + TAGLINE_INDENT}
            y={TITLE_Y - 6}
            fill={PALETTE.muted}
            textLength={right - TEXT_X - TAGLINE_INDENT}
            lengthAdjust="spacing"
            style={{ fontFamily: wordFont, fontWeight: 700, fontSize: 24 }}
          >
            HTTP CAPTURE &amp; TESTING TOOLKIT
          </text>
        </g>

        <g clipPath="url(#kage-above-floor)">{wordText({ ref: word })}</g>
      </g>
    </svg>
  );
}
