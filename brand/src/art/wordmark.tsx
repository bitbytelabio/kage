import { wordFont } from "../fonts";
import { PALETTE } from "../palette";

/**
 * The brush-marker "Kage" wordmark in ink, centred on `cx`, sitting on `baseline`, stretched to `width` and
 * rotated `rotate` degrees about its centre. `slam` 0→1 drops it in from 1.5× scale; needs `<Defs/>`.
 */
export function Wordmark(props: {
  cx: number;
  baseline: number;
  size: number;
  width: number;
  rotate: number;
  slam?: number;
  fill?: string;
}) {
  const { cx, baseline, size, width, rotate } = props;
  const slam = props.slam ?? 1;
  return (
    <g
      transform={`rotate(${rotate} ${cx} ${baseline}) translate(${cx} ${baseline}) scale(${1.5 - 0.5 * slam}) translate(${-cx} ${-baseline})`}
      opacity={Math.min(1, slam * 2)}
      filter="url(#kage-rough)"
    >
      <text
        x={cx}
        y={baseline}
        textAnchor="middle"
        textLength={width}
        lengthAdjust="spacingAndGlyphs"
        fontFamily={wordFont}
        fontSize={size}
        fill={props.fill ?? PALETTE.ink}
      >
        Kage
      </text>
    </g>
  );
}
