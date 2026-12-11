import type { CSSProperties } from "react";
import { CHEVRON, CLONES, MARK_SIZE, PALETTE } from "./geometry";

/** Animation state; omitted = the finished mark. */
export type MarkProgress = {
  /** Front chevron sliding in from the left, 0–1. */
  enter: number;
  /** How far each clone has split off the front chevron, 0–1 (nearest first). */
  split: number[];
  /** Extra horizontal offset per chevron (front first), mark units: the loop's trailing wave. */
  nudge?: number[];
};

export interface MarkProps {
  size: number;
  progress?: MarkProgress;
  style?: CSSProperties;
}

/** Standalone mark: the shadow-clone chevron in its own SVG. */
export function Mark(props: MarkProps) {
  return (
    <svg
      width={props.size}
      height={props.size}
      viewBox={`0 0 ${MARK_SIZE} ${MARK_SIZE}`}
      style={{ overflow: "visible", display: "block", ...props.style }}
    >
      <MarkShapes progress={props.progress} />
    </svg>
  );
}

/** Offset of each chevron (front first, then the clones) at `progress`, in mark units, with its paint. */
export function chevrons(progress?: MarkProgress) {
  const enter = progress?.enter ?? 1;
  const front = (enter - 1) * 6 + (progress?.nudge?.[0] ?? 0);
  return [
    { dx: front, fill: PALETTE.ink, opacity: enter },
    ...CLONES.map((c, i) => {
      const split = progress?.split[i] ?? 1;
      const nudge = (progress?.nudge?.[i + 1] ?? 0) - (progress?.nudge?.[0] ?? 0);
      return { dx: front + nudge + c.dx * split, fill: PALETTE.accent, opacity: split <= 0 ? 0 : c.opacity * Math.min(1, split * 1.5) };
    }),
  ];
}

/** The chevrons in mark units, for use inside another SVG: the request in ink, its two clones in vermilion behind it. */
export function MarkShapes(props: { progress?: MarkProgress; transform?: string }) {
  // Farthest clone first, so nearer ones paint over it while they split.
  const shapes = chevrons(props.progress).reverse();
  return (
    <g transform={props.transform}>
      {shapes.map((c, i) => (
        <path key={i} d={CHEVRON} fill={c.fill} fillOpacity={c.opacity} transform={`translate(${c.dx} 0)`} />
      ))}
    </g>
  );
}
