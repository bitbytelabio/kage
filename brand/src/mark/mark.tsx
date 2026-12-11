import type { CSSProperties } from "react";
import { MARK_BLADE, MARK_FOOT, MARK_LEG, MARK_SIZE, PALETTE } from "./geometry";

/** Animation state; omitted = the finished mark. */
export type MarkProgress = {
  /** Whole mark entering along the diagonal axis, 0–1. */
  enter: number;
  /** How far the shadow cut has separated (0 = sealed, 1 = full razor gap). */
  split: number;
  /** Subtle diagonal shear pulse (in mark units) for seamless loop motion. */
  drift?: number;
};

export interface MarkProps {
  size: number;
  progress?: MarkProgress;
  fill?: string;
  style?: CSSProperties;
}

/** Standalone mark: the monochrome K-Shadow monogram in its own SVG. */
export function Mark(props: MarkProps) {
  return (
    <svg
      width={props.size}
      height={props.size}
      viewBox={`0 0 ${MARK_SIZE} ${MARK_SIZE}`}
      style={{ overflow: "visible", display: "block", ...props.style }}
    >
      <MarkShapes progress={props.progress} fill={props.fill} />
    </svg>
  );
}

/** Per-piece transform & paint for the 3-plane K-Shadow mark at `progress`. */
export function markPieces(progress?: MarkProgress, fill: string = PALETTE.ink) {
  const enter = progress?.enter ?? 1;
  const split = progress?.split ?? 1;
  const drift = progress?.drift ?? 0;

  // Before the slash opens, the lower planes sit 0.75u closer across the 45° cut; opening separates them cleanly.
  const sep = (1 - split) * -0.75;
  const bladeShift = (1 - enter) * -2.2 - drift * 0.45;
  const shadowShift = sep + drift * 0.55;

  return [
    { d: MARK_BLADE, dx: bladeShift, dy: bladeShift, fill, opacity: enter },
    { d: MARK_LEG, dx: bladeShift + shadowShift, dy: bladeShift + shadowShift, fill, opacity: enter },
    { d: MARK_FOOT, dx: bladeShift + shadowShift, dy: bladeShift + shadowShift, fill, opacity: enter },
  ];
}

/** The three geometric planes in mark units, for embedding inside another SVG. */
export function MarkShapes(props: { progress?: MarkProgress; transform?: string; fill?: string }) {
  const pieces = markPieces(props.progress, props.fill);
  return (
    <g transform={props.transform}>
      {pieces.map((p, i) => (
        <path key={i} d={p.d} fill={p.fill} fillOpacity={p.opacity} transform={`translate(${p.dx} ${p.dy})`} />
      ))}
    </g>
  );
}
