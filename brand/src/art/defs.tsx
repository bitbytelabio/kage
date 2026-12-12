import { PALETTE } from "../palette";

/** Shared gradients and filters. Ids are fixed: every rendered page holds exactly one `<svg>` with these. */
export function Defs() {
  return (
    <defs>
      <radialGradient id="kage-paper" cx={0.45} cy={0.4} r={0.75}>
        <stop offset={0} stopColor={PALETTE.paperLight} />
        <stop offset={0.6} stopColor={PALETTE.paper} />
        <stop offset={1} stopColor={PALETTE.paperDark} />
      </radialGradient>
      <linearGradient id="kage-rows-fade" x1={0} y1={0} x2={0} y2={1}>
        <stop offset={0} stopColor="#fff" stopOpacity={0} />
        <stop offset={0.15} stopColor="#fff" stopOpacity={1} />
        <stop offset={0.8} stopColor="#fff" stopOpacity={1} />
        <stop offset={1} stopColor="#fff" stopOpacity={0} />
      </linearGradient>
      {/* Brush edges: ink shapes are displaced by a fixed noise field. */}
      <filter id="kage-rough" x="-5%" y="-5%" width="110%" height="110%">
        <feTurbulence type="fractalNoise" baseFrequency={0.045} numOctaves={2} seed={3} result="noise" />
        <feDisplacementMap in="SourceGraphic" in2="noise" scale={7} xChannelSelector="R" yChannelSelector="G" />
      </filter>
      {/* Paper grain: dark specks from fractal noise. */}
      <filter id="kage-grain" x="0" y="0" width="100%" height="100%">
        <feTurbulence type="fractalNoise" baseFrequency={0.85} numOctaves={2} seed={9} stitchTiles="stitch" />
        <feColorMatrix values="0 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0.9 0 0 0 -0.32" />
      </filter>
    </defs>
  );
}

/** Paper grain over `width`×`height`; draw it last. */
export function Grain(props: { width: number; height: number }) {
  return <rect width={props.width} height={props.height} filter="url(#kage-grain)" opacity={0.55} />;
}
