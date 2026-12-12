import { PALETTE } from "../palette";
import { COLLAR, EYE_PIVOT, EYES, HEAD, SCARF, SCARF_PIVOT, TORSO } from "./geometry";

/** Animation state of the figure. `wind` is radians; the rest run 0–1. */
export type ArtState = {
  /** Figure rising into place. */
  body: number;
  /** Eyes opening. */
  eyes: number;
  /** 1 = eyes closed. */
  blink: number;
  /** Scarf unfurled. */
  scarf: number;
  /** Scarf wave phase. */
  wind: number;
};

export const ART_FINAL: ArtState = { body: 1, eyes: 1, blink: 0, scarf: 1, wind: 0 };

/** The ink ninja in badge units (512×512); needs `<Defs/>` in the same SVG. */
export function MascotArt(props: { s: ArtState }) {
  const s = props.s;
  const open = s.eyes * (1 - 0.92 * s.blink);
  return (
    <g transform={`translate(0 ${(1 - s.body) * 200})`} filter="url(#kage-rough)">
      <g
        transform={`translate(${SCARF_PIVOT.x} ${SCARF_PIVOT.y}) rotate(${5 * Math.sin(s.wind)}) skewY(${4 * Math.sin(s.wind + 1)}) scale(${s.scarf}) translate(${-SCARF_PIVOT.x} ${-SCARF_PIVOT.y})`}
      >
        <path d={SCARF} fill={PALETTE.chalk} />
      </g>
      <path d={TORSO} fill={PALETTE.ink} />
      <path d={HEAD} fill={PALETTE.ink} />
      {COLLAR.map((d) => (
        <path key={d} d={d} fill={PALETTE.chalk} />
      ))}
      <g transform={`translate(${EYE_PIVOT.x} ${EYE_PIVOT.y}) scale(1 ${open}) translate(${-EYE_PIVOT.x} ${-EYE_PIVOT.y})`}>
        {EYES.map((d) => (
          <path key={d} d={d} fill={PALETTE.chalk} />
        ))}
      </g>
    </g>
  );
}
